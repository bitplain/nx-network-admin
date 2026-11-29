package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func mockJSON(dst, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

func testController(t *testing.T, rpc rpcFunc) *controller {
	t.Helper()
	journal, err := openJournal(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := settings{Username: "admin", Hosts: []host{
		{ID: "a", Kind: "apu", Transport: "local"},
		{ID: "b", Kind: "apu", Transport: "ssh"},
	}}
	cfg.Cluster.Hosts, cfg.Cluster.Interface = []string{"a", "b"}, "wg0"
	hash, err := bcrypt.GenerateFromPassword([]byte("test-password-one"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	cfg.PasswordHash = string(hash)
	return newController(cfg, journal, rpc)
}

func clusterSnapshot(h host) wgSnapshot {
	return wgSnapshot{
		Owner: h.ID == "a",
		Interfaces: []wgInterface{{
			Name: "wg0", PublicKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
			Addresses: []string{"10.70.40.1/24"},
		}},
	}
}

func peerProposal() proposal {
	return proposal{Kind: "wg.peer", Hosts: []string{"a", "b"}, Interface: "wg0",
		Name: "test-peer", Endpoint: "vpn.example.test:51820", AllowedIPs: []string{"10.70.40.8/32"}}
}

func TestClusterApplyAndSingleUseSecret(t *testing.T) {
	var events []string
	c := testController(t, func(_ context.Context, h host, op string, args map[string]any, dest any) error {
		switch op {
		case "wg.inventory":
			return mockJSON(dest, clusterSnapshot(h))
		case "wg.peer.preview":
			return mockJSON(dest, hostPreview{Revision: "rev-" + h.ID})
		case "wg.peer.apply":
			events = append(events, h.ID)
			if args["revision"] != "rev-"+h.ID || !validKey(args["public_key"].(string)) {
				t.Fatalf("incorrect approved payload sent to %s", h.ID)
			}
			return mockJSON(dest, map[string]string{"token": "token-" + h.ID})
		case "wg.rollback":
			events = append(events, "rollback-"+h.ID)
			return nil
		default:
			t.Fatalf("unexpected RPC %s", op)
			return nil
		}
	})
	p, err := c.preview(context.Background(), peerProposal())
	if err != nil || p.Hosts[0].ID != "b" {
		t.Fatalf("invalid HA preview: %v", err)
	}
	body, _ := json.Marshal(p)
	if bytes.Contains(body, []byte("PrivateKey")) {
		t.Fatal("premature secret disclosure")
	}
	row, err := c.apply(p.ID)
	if err != nil || row.Status != "done" || row.Profile == nil || !row.Rollbackable {
		t.Fatalf("apply failed: %v %s", err, row.Status)
	}
	if !strings.Contains(row.Profile.Config, "AllowedIPs = 10.70.40.0/24") || !strings.HasPrefix(row.Profile.QR, "data:image/png;base64,") {
		t.Fatal("incorrect profile or QR")
	}
	if _, err = c.apply(p.ID); err == nil {
		t.Fatal("replayed profile")
	}
	stored, _ := os.ReadFile(c.journal.path)
	if bytes.Contains(stored, []byte("PrivateKey")) || bytes.Contains(stored, []byte("data:image")) {
		t.Fatal("client credentials are in the journal")
	}
	if _, err = c.rollback(p.ID); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(events, []string{"b", "a", "rollback-a", "rollback-b"}) {
		t.Fatalf("incorrect node order: %v", events)
	}
}

func TestPairFailureRollsBackStandby(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		err    error
		status string
	}{
		{"stale", agentFailure{"stale config revision"}, "rolled_back"},
		{"lost connection", errRPC, "unknown"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var rolledBack bool
			c := testController(t, func(_ context.Context, h host, op string, args map[string]any, dest any) error {
				switch op {
				case "wg.inventory":
					return mockJSON(dest, clusterSnapshot(h))
				case "wg.peer.preview":
					return mockJSON(dest, hostPreview{Revision: "fixture"})
				case "wg.peer.apply":
					if h.ID == "a" {
						return scenario.err
					}
					return mockJSON(dest, map[string]string{"token": "standby"})
				case "wg.rollback":
					rolledBack = h.ID == "b" && args["token"] == "standby"
					return nil
				}
				return errors.New("unexpected RPC")
			})
			p, err := c.preview(context.Background(), peerProposal())
			if err != nil {
				t.Fatal(err)
			}
			row, err := c.apply(p.ID)
			if err != nil || row.Status != scenario.status || row.Profile != nil || !rolledBack {
				t.Fatalf("unexpected recovery: %v %s", err, row.Status)
			}
		})
	}
}

func TestAPIMutationsRequireAuthorizationAndOrigin(t *testing.T) {
	c := testController(t, func(_ context.Context, _ host, _ string, _ map[string]any, _ any) error {
		t.Fatal("unapproved request reached a host")
		return nil
	})
	mux := http.NewServeMux()
	c.routes(mux)
	for _, scenario := range []struct {
		auth, header bool
		origin       string
		code         int
	}{
		{false, true, "", http.StatusUnauthorized},
		{true, false, "", http.StatusForbidden},
		{true, true, "https://other.example", http.StatusForbidden},
		{true, true, "https://addon.example", http.StatusBadRequest},
	} {
		req := httptest.NewRequest(http.MethodPost, "https://addon.example/api/plans", strings.NewReader(`{"unknown":"value"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", scenario.origin)
		if scenario.auth {
			req.SetBasicAuth("admin", "test-password-one")
		}
		if scenario.header {
			req.Header.Set("X-NX-Network-Admin", "1")
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != scenario.code {
			t.Fatalf("got %d, want %d", w.Code, scenario.code)
		}
	}
}

func TestObserverInventoryOnlyUsesObserverRPC(t *testing.T) {
	var operations []string
	c := testController(t, func(_ context.Context, h host, op string, _ map[string]any, dest any) error {
		operations = append(operations, op)
		if h.ID != "b" || op != "observer.inventory" {
			t.Fatal("observer poll reached an unexpected host or subsystem")
		}
		return mockJSON(dest, map[string]string{"vip_owner": "not_local"})
	})
	mux := http.NewServeMux()
	c.routes(mux)
	req := httptest.NewRequest(http.MethodGet, "https://addon.example/api/hosts/b/inventory?view=observer", nil)
	req.SetBasicAuth("admin", "test-password-one")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK || len(operations) != 1 || !strings.Contains(w.Body.String(), `"observer":{"vip_owner":"not_local"}`) {
		t.Fatalf("unexpected observer response %d %s", w.Code, w.Body.String())
	}
}

func TestSubscriptionURLIsKeptOutOfPreviewAndJournal(t *testing.T) {
	const link = "https://sub.example.test/provider?token=test-sensitive-subscription"
	c := testController(t, func(_ context.Context, _ host, op string, args map[string]any, dest any) error {
		if args["url"] != link || args["action"] != "upsert" {
			t.Fatalf("incorrect subscription payload for %s", op)
		}
		switch op {
		case "mihomo.subscription.preview":
			return mockJSON(dest, map[string]any{
				"revision": "before", "summary": map[string]any{
					"action": "upsert", "route": "vpn", "subscription_count": 1,
					"unexpected_private_url": link,
				},
			})
		case "mihomo.subscription.apply":
			if args["revision"] != "before" {
				t.Fatal("preview revision was not carried to apply")
			}
			return mockJSON(dest, map[string]string{"token": "subscription-receipt"})
		default:
			t.Fatalf("unexpected RPC %s", op)
			return nil
		}
	})
	p, err := c.preview(context.Background(), proposal{
		Kind: "mihomo.subscription", Hosts: []string{"a"}, Name: "vpn-a",
		Action: "upsert", URL: link, Route: "vpn",
	})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(p)
	if err != nil || strings.Contains(string(body), "test-sensitive-subscription") {
		t.Fatal("subscription URL appeared in preview")
	}
	result, err := c.apply(p.ID)
	if err != nil || result.Status != "done" {
		t.Fatalf("subscription apply failed: %v, %s", err, result.Status)
	}
	journal, err := os.ReadFile(c.journal.path)
	if err != nil || strings.Contains(string(journal), "test-sensitive-subscription") {
		t.Fatal("subscription URL appeared in journal")
	}
}

func TestSubscriptionRequiresHTTPSAndValidRoute(t *testing.T) {
	c := testController(t, func(_ context.Context, _ host, _ string, _ map[string]any, _ any) error {
		t.Fatal("invalid subscription preview reached a host")
		return nil
	})
	for _, p := range []proposal{
		{Kind: "mihomo.subscription", Hosts: []string{"a"}, Name: "vpn", Action: "upsert", URL: "http://sub.example.test"},
		{Kind: "mihomo.subscription", Hosts: []string{"a"}, Name: "vpn", Action: "upsert", URL: "https://u:p@sub.example.test"},
		{Kind: "mihomo.subscription", Hosts: []string{"a"}, Action: "route", Route: "unknown"},
		{Kind: "mihomo.subscription", Hosts: []string{"a"}, Action: "route", Route: "vpn", Name: "vpn"},
		{Kind: "mihomo.subscription", Hosts: []string{"a"}, Name: "vpn", Action: "refresh", Route: "vpn"},
	} {
		if _, err := c.preview(context.Background(), p); err == nil {
			t.Fatal("invalid subscription proposal accepted")
		}
	}
}
