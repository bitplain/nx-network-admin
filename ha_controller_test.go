package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestReadOnlyReplicaRejectsDirectAPIMutations(t *testing.T) {
	c := testController(t, func(context.Context, host, string, map[string]any, any) error {
		t.Fatal("read-only request reached a host")
		return nil
	})
	c.cfg.ReadOnly = true
	mux := http.NewServeMux()
	c.routes(mux)
	paths := []string{
		"/api/plans", "/api/plans/fake/apply", "/api/jobs/fake/rollback", "/api/probe",
		"/api/cluster/host-key", "/api/cluster/preview", "/api/cluster/apply",
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			for _, authorized := range []bool{false, true} {
				req := httptest.NewRequest(http.MethodPost, "https://10.70.40.2:9443"+path, strings.NewReader("{}"))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Origin", "https://10.70.40.2:9443")
				req.Header.Set("X-NX-Network-Admin", "1")
				expected := http.StatusUnauthorized
				if authorized {
					req.SetBasicAuth("admin", "test-password-one")
					expected = http.StatusForbidden
				}
				w := httptest.NewRecorder()
				mux.ServeHTTP(w, req)
				if w.Code != expected {
					t.Fatalf("got %d, want %d", w.Code, expected)
				}
			}
		})
	}
}

func TestReadOnlyReplicaReportsAvailabilityWithPeerDown(t *testing.T) {
	for _, ownsVIP := range []bool{true, false} {
		c := testController(t, func(ctx context.Context, h host, op string, _ map[string]any, dest any) error {
			if _, ok := ctx.Deadline(); !ok {
				t.Error("replica inventory RPC has no deadline")
			}
			if h.ID == "b" {
				return errRPC
			}
			if op == "wg.inventory" {
				wg := clusterSnapshot(h)
				wg.Owner = ownsVIP
				return mockJSON(dest, wg)
			}
			return mockJSON(dest, map[string]string{})
		})
		c.cfg.ReadOnly = true
		c.cfg.Cluster.VIP = "10.70.40.1"
		mux := http.NewServeMux()
		c.routes(mux)
		get := func(path string, authorize bool) *httptest.ResponseRecorder {
			t.Helper()
			req := httptest.NewRequest(http.MethodGet, "https://10.70.40.2:9443"+path, nil)
			if authorize {
				req.SetBasicAuth("admin", "test-password-one")
			}
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			return w
		}
		if w := get("/ha/health", false); w.Code != http.StatusNoContent || w.Body.Len() != 0 {
			t.Fatalf("replica readiness returned %d %q", w.Code, w.Body.String())
		}
		if w := get("/api/hosts/a/inventory", false); w.Code != http.StatusUnauthorized {
			t.Fatal("inventory authentication was bypassed")
		}
		var pair clusterView
		w := get("/api/cluster", true)
		owner := ""
		if ownsVIP {
			owner = "a"
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &pair) != nil || !pair.ReadOnly || pair.Status != "degraded" ||
			pair.Owner != owner || pair.VIP != "10.70.40.1" || !slices.Equal(pair.Unreachable, []string{"b"}) {
			t.Fatalf("wrong degraded state: %d %q", w.Code, w.Body.String())
		}
		var inventory map[string]json.RawMessage
		w = get("/api/hosts/a/inventory", true)
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &inventory) != nil ||
			len(inventory["wireguard"]) == 0 || len(inventory["mihomo"]) == 0 || len(inventory["observer"]) == 0 {
			t.Fatalf("local inventory was lost: %d %q", w.Code, w.Body.String())
		}
		w = get("/api/hosts", true)
		var list struct {
			ReadOnly bool `json:"read_only"`
			Hosts    []struct {
				ReadOnly bool `json:"read_only"`
			} `json:"hosts"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &list) != nil || !list.ReadOnly ||
			len(list.Hosts) != 2 || !list.Hosts[0].ReadOnly || !list.Hosts[1].ReadOnly {
			t.Fatalf("wrong mode in inventory: %d %q", w.Code, w.Body.String())
		}
	}
}

func TestRegularControllerDoesNotAdvertiseHAReadiness(t *testing.T) {
	c := testController(t, nil)
	mux := http.NewServeMux()
	c.routes(mux)
	req := httptest.NewRequest(http.MethodGet, "https://addon.example/ha/health", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("regular controller advertised HA readiness with status %d", w.Code)
	}
}
