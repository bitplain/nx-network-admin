package observer

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func sampleConfig(t *testing.T) config {
	t.Helper()
	return config{Node: "apu-a", VIP: "192.0.2.10", Exits: []string{"Exit / Париж"}, StateDir: t.TempDir()}
}

func TestVIPOnlyNotifiesAfterStandby(t *testing.T) {
	cfg := sampleConfig(t)
	s := newState(cfg)
	now := time.Now().UTC()
	for _, owner := range []string{"local", "local", "unknown", "local"} {
		s.observeVIP(owner, now, true)
	}
	if len(s.Events) != 0 {
		t.Fatalf("startup or transient lookup error created events: %+v", s.Events)
	}
	for _, owner := range []string{"not_local", "unknown", "local", "local"} {
		s.observeVIP(owner, now, true)
	}
	if len(s.Events) != 2 || s.Events[0].Kind != "vip_lost" || s.Events[0].Delivery != "" ||
		s.Events[1].Kind != "vip_acquired" || s.Events[1].Delivery != "pending" {
		t.Fatalf("unexpected transition events: %+v", s.Events)
	}
	if s.Events[0].ID == s.Events[1].ID {
		t.Fatal("two events share an ID")
	}
}

func TestVIPOwnershipUsesLocalAddresses(t *testing.T) {
	vip := netip.MustParseAddr("192.0.2.10")
	get := func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("192.0.2.10"), Mask: net.CIDRMask(24, 32)}}, nil
	}
	if got := vipOwner(vip, get); got != "local" {
		t.Fatalf("ownership = %q", got)
	}
	if got := vipOwner(netip.MustParseAddr("192.0.2.11"), get); got != "not_local" {
		t.Fatalf("nonlocal ownership = %q", got)
	}
	if got := vipOwner(vip, func() ([]net.Addr, error) { return nil, errors.New("addresses unavailable") }); got != "unknown" {
		t.Fatalf("failed lookup ownership = %q", got)
	}
	if got := vipOwner(netip.Addr{}, func() ([]net.Addr, error) { t.Fatal("exit-only monitoring inspected addresses"); return nil, nil }); got != "unknown" {
		t.Fatalf("unconfigured ownership = %q", got)
	}
}

func TestExitThresholdsAndControllerOutage(t *testing.T) {
	s := newState(sampleConfig(t))
	name := s.Exits[0].Name
	now := time.Now().UTC()
	var kinds []string
	for _, step := range []struct {
		result string
		status string
		count  int
	}{
		{"up", "up", 0},
		{"down", "up", 0}, {"down", "up", 0}, {"unknown", "unknown", 0},
		{"down", "up", 0}, {"down", "up", 0}, {"down", "down", 1}, {"down", "down", 1},
		{"unknown", "unknown", 1}, {"up", "down", 1}, {"up", "up", 2},
	} {
		s.observeExits([]probeResult{{Name: name, Status: step.result, DelayMS: 27}}, now, true)
		if s.Exits[0].Status != step.status || len(s.Events) != step.count {
			t.Fatalf("after %q: exit=%+v events=%+v", step.result, s.Exits[0], s.Events)
		}
	}
	for _, event := range s.Events {
		kinds = append(kinds, event.Kind)
	}
	if !reflect.DeepEqual(kinds, []string{"exit_down", "exit_recovered"}) {
		t.Fatalf("event kinds = %v", kinds)
	}
	if s.Exits[0].DelayMS == nil || *s.Exits[0].DelayMS != 27 {
		t.Fatalf("fresh delay was not published: %+v", s.Exits[0])
	}
}

func TestMihomoOnlyProbesIndividualExit(t *testing.T) {
	name := "Exit / Париж"
	wantPath := "/proxies/Exit%20%2F%20%D0%9F%D0%B0%D1%80%D0%B8%D0%B6"
	metadata := `{"name":"Exit / Париж","type":"Shadowsocks"}`
	probeCode := 200
	probeBody := `{"delay":42}`
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet || req.Header.Get("Authorization") != "Bearer test-controller-secret" {
			t.Errorf("unexpected controller request method or auth")
		}
		switch req.URL.EscapedPath() {
		case wantPath:
			io.WriteString(w, metadata)
		case wantPath + "/delay":
			calls++
			if req.URL.Query().Get("url") != defaultProbeURL || req.URL.Query().Get("timeout") != "5000" || req.URL.Query().Get("expected") != "204" {
				t.Errorf("unexpected delay arguments: %s", req.URL.RawQuery)
			}
			w.WriteHeader(probeCode)
			io.WriteString(w, probeBody)
		default:
			t.Errorf("unexpected controller route: %s", req.URL.EscapedPath())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	probe := mihomoClient{address: server.URL, secret: "test-controller-secret", probeURL: defaultProbeURL, client: server.Client()}
	for _, step := range []struct {
		code int
		body string
		want string
	}{{200, `{"delay":42}`, "up"}, {503, `{"message":"An error occurred in the delay test"}`, "down"}, {504, `{"message":"Timeout"}`, "down"}, {503, `Service unavailable`, "unknown"}, {401, `{"message":"Unauthorized"}`, "unknown"}, {200, `{"delay":0}`, "unknown"}} {
		probeCode, probeBody = step.code, step.body
		if got := probe.probe(context.Background(), name); got.Status != step.want || got.Status == "up" && got.DelayMS != 42 {
			t.Fatalf("with %d: got %+v", step.code, got)
		}
	}
	metadata = `{"name":"Exit / Париж","type":"Selector","all":["Test"]}`
	before := calls
	if got := probe.probe(context.Background(), name); got.Status != "unknown" || calls != before {
		t.Fatalf("selector was probed: %+v count=%d", got, calls)
	}
	server.Close()
	if got := probe.probe(context.Background(), name); got.Status != "unknown" {
		t.Fatalf("inaccessible controller yielded %+v", got)
	}
}

func TestTelegramHTTPSAndDurableRetry(t *testing.T) {
	const token = "123456:known_test_token"
	const chat = "-10042"
	code, answer := http.StatusTooManyRequests, `{"ok":false,"parameters":{"retry_after":40},"description":"`+token+`"}`
	var messages []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.TLS == nil || req.Method != http.MethodPost || req.Host != "api.telegram.org" || req.URL.Path != "/bot"+token+"/sendMessage" {
			t.Errorf("unexpected Telegram request method or destination")
		}
		var payload map[string]string
		if err := json.NewDecoder(req.Body).Decode(&payload); err != nil || payload["chat_id"] != chat {
			t.Errorf("incorrect Telegram payload or recipient: %v", err)
		}
		messages = append(messages, payload["text"])
		w.WriteHeader(code)
		io.WriteString(w, answer)
	}))
	defer server.Close()
	client := server.Client()
	transport := client.Transport.(*http.Transport)
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	transport.TLSClientConfig.ServerName = "example.com"
	notifier := telegramClient{token: token, chatID: chat, client: client}

	cfg := sampleConfig(t)
	cfg.telegramToken = token
	s := newState(cfg)
	now := time.Now().UTC()
	s.observeVIP("not_local", now, true)
	s.observeVIP("local", now, true)
	first := s.reserveDelivery(now)
	if first == nil {
		t.Fatal("missing pending delivery")
	}
	if err := s.persist(cfg.StateDir); err != nil {
		t.Fatal(err)
	}
	result := notifier.send(context.Background(), *first)
	if result.Sent || result.RetryAfter != 40*time.Second {
		t.Fatalf("expected timed retry, got %+v", result)
	}
	s.finishDelivery(result, now)
	if err := s.persist(cfg.StateDir); err != nil {
		t.Fatal(err)
	}
	for _, filename := range []string{"status.json", "state.json"} {
		raw, err := os.ReadFile(filepath.Join(cfg.StateDir, filename))
		if err != nil || strings.Contains(string(raw), token) || strings.Contains(string(raw), chat) {
			t.Fatalf("file privacy violation or bad state read: %v", err)
		}
	}
	restored, err := loadState(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if restored.reserveDelivery(now.Add(39*time.Second)) != nil {
		t.Fatal("retry ignored persisted cooldown")
	}
	code, answer = http.StatusOK, `{"ok":true}`
	second := restored.reserveDelivery(now.Add(40 * time.Second))
	if second == nil || second.ID != first.ID {
		t.Fatal("did not restore the pending event")
	}
	result = notifier.send(context.Background(), *second)
	restored.finishDelivery(result, now.Add(40*time.Second))
	if !result.Sent || restored.Events[0].Delivery != "sent" || len(messages) != 2 || messages[0] != messages[1] {
		t.Fatalf("unexpected Telegram retry result: %+v, attempts=%d", result, len(messages))
	}
}

func TestValidateConfigRejectsPublicControllerAndUnsafeFiles(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "mihomo")
	configPath := filepath.Join(dir, "observer.json")
	if err := os.WriteFile(secret, []byte("test-controller-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := map[string]any{"node": "apu-a", "vip": "192.0.2.10", "exits": []string{"NYC"}, "mihomo_secret_file": secret, "mihomo_address": "127.0.0.1:9090", "state_dir": filepath.Join(dir, "not-yet-created")}
	verify := func(wantValid bool) {
		t.Helper()
		data, err := json.Marshal(settings)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(configPath, data, 0640); err != nil {
			t.Fatal(err)
		}
		if err = ValidateConfig(configPath); (err == nil) != wantValid {
			t.Fatalf("ValidateConfig success = %t, want %t: %v", err == nil, wantValid, err)
		}
	}
	verify(true)
	delete(settings, "vip")
	verify(true)
	settings["mihomo_address"] = "192.0.2.10:9090"
	verify(false)
	settings["mihomo_address"] = "127.0.0.1:9090"
	settings["probe_url"] = "https://user:secret@example.org/path?token=secret"
	verify(false)
	delete(settings, "probe_url")
	if err := os.Chmod(secret, 0644); err != nil {
		t.Fatal(err)
	}
	verify(false)
}
