package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func fakeIPTestStateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func fakeIPTestBroker(t *testing.T, slot int, owner func() bool) *fakeIPBroker {
	t.Helper()
	ledger, err := openFakeIPLedger(fakeIPTestStateDir(t), slot)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ledger.file.Close() })
	return &fakeIPBroker{ledger: ledger, ownsVIP: owner}
}

func TestFakeIPBrokerReplicatesAndKeepsCachedAliasesAtFailoverAndFailback(t *testing.T) {
	ctx := t.Context()
	primaryOwns, standbyOwns := true, false
	primary := fakeIPTestBroker(t, 0, func() bool { return primaryOwns })
	standby := fakeIPTestBroker(t, 1, func() bool { return standbyOwns })
	primary.exchange = func(_ context.Context, req fakeIPMessage) (fakeIPMessage, error) {
		return standby.peerRequest(req)
	}
	standby.exchange = func(context.Context, fakeIPMessage) (fakeIPMessage, error) {
		return fakeIPMessage{}, errFakeIPPeerDown
	}
	initial, err := primary.allocate(ctx, "original.example")
	if err != nil || initial.IP != "198.18.64.4" {
		t.Fatalf("initial alias: %+v, %v", initial, err)
	}
	primaryOwns, standbyOwns = false, true
	if cached, err := standby.reverse(ctx, initial.IP); err != nil || cached.Host != "original.example" {
		t.Fatalf("old alias after primary poweroff: %+v, %v", cached, err)
	}
	newAlias, err := standby.allocate(ctx, "during-outage.example")
	if err != nil || newAlias.IP != "198.18.128.0" {
		t.Fatalf("new alias while primary is offline: %+v, %v", newAlias, err)
	}
	primaryOwns, standbyOwns = true, false
	duringOutage, err := primary.reverse(ctx, newAlias.IP)
	if err != nil || duringOutage.Host != "during-outage.example" {
		t.Fatalf("old alias from live standby at failback: %+v, %v", duringOutage, err)
	}
	primary.exchange = func(context.Context, fakeIPMessage) (fakeIPMessage, error) {
		return fakeIPMessage{}, errFakeIPPeerDown
	}
	if saved, err := primary.reverse(ctx, newAlias.IP); err != nil || saved.Host != duringOutage.Host {
		t.Fatalf("failback did not retain the recovered alias: %+v, %v", saved, err)
	}
	if _, err := standby.allocate(ctx, "not-current-owner.example"); err == nil {
		t.Fatal("inactive and isolated broker issued a new alias")
	}
}

func TestFakeIPBrokerNeedsCorrectPeerAckAndRetriesSameAlias(t *testing.T) {
	ctx := t.Context()
	b := fakeIPTestBroker(t, 0, func() bool { return true })
	b.exchange = func(_ context.Context, req fakeIPMessage) (fakeIPMessage, error) {
		return fakeIPMessage{Host: "wrong.example", IP: req.IP}, nil
	}
	if reply, err := b.allocate(ctx, "target.example"); err == nil || reply.IP != "" {
		t.Fatal("broker issued an alias without correct acknowledgment")
	}
	b.exchange = func(_ context.Context, req fakeIPMessage) (fakeIPMessage, error) {
		if req.IP != "198.18.64.4" {
			t.Fatalf("allocation changed during retry: %q", req.IP)
		}
		return fakeIPMessage{Host: req.Host, IP: req.IP}, nil
	}
	if reply, err := b.allocate(ctx, "target.example"); err != nil || reply.IP != "198.18.64.4" {
		t.Fatalf("alias could not be retried idempotently: %+v, %v", reply, err)
	}
}

func TestFakeIPBrokerPeerRejectsUnauthenticatedAndWrongSlotWrites(t *testing.T) {
	b := fakeIPTestBroker(t, 0, func() bool { return true })
	token := strings.Repeat("b", 64)
	handler := b.peerHandler(token)
	for _, scenario := range []struct {
		name string
		auth string
		ip   string
		code int
	}{
		{"wrong token", "Bearer other", "198.18.128.0", http.StatusUnauthorized},
		{"local slot", "Bearer " + token, "198.18.64.4", http.StatusBadRequest},
		{"old standalone pool", "Bearer " + token, "198.18.0.4", http.StatusBadRequest},
		{"peer slot", "Bearer " + token, "198.18.128.0", http.StatusOK},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			data, err := json.Marshal(fakeIPMessage{Op: "replicate", IP: scenario.ip, Host: "peer.example"})
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodPost, fakeIPPeerPath, strings.NewReader(string(data)))
			r.Header.Set("Authorization", scenario.auth)
			w := httptest.NewRecorder()
			handler(w, r)
			if w.Code != scenario.code {
				t.Fatalf("unexpected status: %d", w.Code)
			}
			host, found := b.ledger.find(netip.MustParseAddr(scenario.ip))
			if found != (scenario.code == http.StatusOK) || (found && host != "peer.example") {
				t.Fatalf("invalid persistence outcome: %q, %v", host, found)
			}
		})
	}
}

func TestFakeIPLedgerKeepsAliasesAndHighWatermarkAfterRestart(t *testing.T) {
	dir := fakeIPTestStateDir(t)
	ledger, err := openFakeIPLedger(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	row, _, err := ledger.allocate("both.example", true)
	if err != nil {
		t.Fatal(err)
	}
	other := fakeIPAlias{IP: netip.MustParseAddr("198.18.128.0"), Host: row.Host}
	if err := ledger.importAlias(other); err != nil {
		t.Fatal(err)
	}
	if err := ledger.importAlias(fakeIPAlias{IP: row.IP, Host: "different.example"}); err == nil {
		t.Fatal("existing Fake-IP could be reassigned")
	}
	if err := ledger.file.Close(); err != nil {
		t.Fatal(err)
	}
	ledger, err = openFakeIPLedger(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.file.Close()
	for _, alias := range []fakeIPAlias{row, other} {
		if host, ok := ledger.find(alias.IP); !ok || host != alias.Host {
			t.Fatalf("lost alias after restart: %+v", alias)
		}
	}
	next, _, err := ledger.allocate("next.example", true)
	if err != nil || next.IP.String() != "198.18.64.5" {
		t.Fatalf("unexpected restarted allocator state: %+v, %v", next, err)
	}
	if _, err := openFakeIPLedger(dir, 0); err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Fatalf("concurrent ledger writers were not rejected: %v", err)
	}
}

func TestFakeIPBrokerReachablePeerFailureIsNotDegradedMode(t *testing.T) {
	b := fakeIPTestBroker(t, 0, func() bool { return true })
	b.exchange = func(context.Context, fakeIPMessage) (fakeIPMessage, error) {
		return fakeIPMessage{}, errors.New("peer certificate rejected")
	}
	if reply, err := b.allocate(t.Context(), "target.example"); err == nil || reply.IP != "" {
		t.Fatal("peer authentication failure permitted unreplicated allocation")
	}
}
