package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestWritableVIPRoutesMutationOnlyToLocalBackend(t *testing.T) {
	const vip = "192.168.40.10:9443"
	var localPosts, peerPosts atomic.Int32
	makeServer := func(posts *atomic.Int32, code int) *httptest.Server {
		ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/ha/ready" {
				w.WriteHeader(204)
				return
			}
			if r.Header.Get(vipOriginHeader) != vip {
				t.Error("the gateway must replace a forged marker")
			}
			if r.Method == http.MethodPost {
				posts.Add(1)
			}
			w.WriteHeader(code)
		}))
		t.Cleanup(ts.Close)
		return ts
	}
	local, peer := makeServer(&localPosts, 503), makeServer(&peerPosts, 200)
	backends := [2]vipBackend{
		{address: local.Listener.Addr().String(), role: "local", transport: local.Client().Transport},
		{address: peer.Listener.Addr().String(), role: "peer", transport: peer.Client().Transport},
	}
	handler := vipGatewayHandler(vipGatewayConfig{Listen: vip, AllowWrites: true,
		AllowedClients: []netip.Prefix{netip.MustParsePrefix("192.168.40.0/24")}}, backends)
	send := func(method, path, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		r.Host, r.RemoteAddr = vip, "192.168.40.25:34110"
		r.Header.Set(vipOriginHeader, "fake")
		r.Header.Set("X-NX-Network-Admin", "1")
		r.Header.Set("Origin", origin)
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, r)
		return res
	}
	if got := send("POST", "/api/plans", "https://untrusted.test"); got.Code != 403 {
		t.Fatalf("cross-origin write = %d", got.Code)
	}
	if got := send("POST", "/api/cluster/apply", "https://"+vip); got.Code != 404 {
		t.Fatalf("cluster enrollment over VIP = %d", got.Code)
	}
	if got := send("POST", "/api/plans", "https://"+vip); got.Code != 503 || localPosts.Load() != 1 || peerPosts.Load() != 0 {
		t.Fatalf("mutation retried or routed incorrectly: %d local=%d peer=%d", got.Code, localPosts.Load(), peerPosts.Load())
	}
	if got := send("GET", "/api/hosts", ""); got.Code != 200 || got.Header().Get(vipBackendHeader) != "peer" {
		t.Fatalf("read did not fail over: %d %v", got.Code, got.Header())
	}
}

func TestWritableVIPRejectsDirectBackendSpoofAndLostLeadership(t *testing.T) {
	password := "fixture-password"
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	cfg := settings{
		Listen: "192.168.40.11:9443", VIPWriteAddress: "192.168.40.10:9443",
		Username: "operator", PasswordHash: string(hash),
		Hosts:   []host{{ID: "primary", Transport: "local"}, {ID: "standby", Transport: "ssh"}},
		Cluster: clusterConfig{Hosts: []string{"primary", "standby"}, Interface: "wg0", VIP: "192.168.40.10"},
	}
	owner := "primary"
	offline := false
	c := newController(cfg, nil, func(_ context.Context, h host, _ string, _ map[string]any, dst any) error {
		if offline && h.ID == "standby" {
			return errRPC
		}
		*dst.(*wgSnapshot) = wgSnapshot{Owner: h.ID == owner,
			Interfaces: []wgInterface{{Name: "wg0", PublicKey: strings.Repeat("A", 43) + "="}}}
		return nil
	})
	wrapped := c.admin(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	for _, tc := range []struct {
		source string
		want   int
	}{{"192.168.40.15:12000", 403}, {"192.168.40.11:12000", 204}} {
		r := httptest.NewRequest("POST", "/api/plans", nil)
		r.Host, r.RemoteAddr = cfg.Listen, tc.source
		r.Header.Set(vipOriginHeader, cfg.VIPWriteAddress)
		r.Header.Set("Origin", "https://"+cfg.VIPWriteAddress)
		r.Header.Set("X-NX-Network-Admin", "1")
		r.SetBasicAuth(cfg.Username, password)
		out := httptest.NewRecorder()
		wrapped(out, r)
		if out.Code != tc.want {
			t.Fatalf("source %s = %d, want %d", tc.source, out.Code, tc.want)
		}
	}
	p := proposal{Kind: "wg.peer", Hosts: cfg.Cluster.Hosts, Interface: "wg0"}
	if err := c.verifyVIPProposal(context.Background(), p); err != nil {
		t.Fatalf("local leader with both nodes: %v", err)
	}
	p.Hosts = []string{"primary"}
	if c.verifyVIPProposal(context.Background(), p) == nil {
		t.Fatal("one-sided peer mutation accepted")
	}
	p.Hosts = cfg.Cluster.Hosts
	owner = "standby"
	if c.verifyVIPProposal(context.Background(), p) == nil {
		t.Fatal("former VIP owner accepted a mutation")
	}
	owner, offline = "primary", true
	if c.verifyVIPProposal(context.Background(), p) == nil {
		t.Fatal("isolated VIP owner accepted a mutation")
	}
}
