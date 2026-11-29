package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestHAEnrollmentClosesPrimaryWriteRoutesWithoutRestart(t *testing.T) {
	c := testController(t, nil)
	mux := http.NewServeMux()
	c.routes(mux)
	check := func(method, path string, want int) {
		t.Helper()
		r := httptest.NewRequest(method, "https://10.70.40.2:9443"+path, nil)
		r.SetBasicAuth("admin", "test-password-one")
		r.Header.Set("X-NX-Network-Admin", "1")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s returned %d instead of %d", method, path, w.Code, want)
		}
	}
	check(http.MethodGet, "/ha/health", http.StatusNotFound)
	c.enrolled.Store(&clusterEnrollment{Cluster: clusterInput{AdminVIP: true}})
	check(http.MethodGet, "/ha/health", http.StatusNoContent)
	check(http.MethodPost, "/api/plans", http.StatusForbidden)
}

func TestClusterCertificateCoversOnlyRequestedIP(t *testing.T) {
	leaf, private, digest, err := clusterCertificate("192.168.99.10")
	if err != nil || len(digest) != 64 {
		t.Fatalf("bad certificate: %v", err)
	}
	pair, err := tls.X509KeyPair(leaf, private)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if cert.VerifyHostname("192.168.99.10") != nil || cert.VerifyHostname("192.168.99.11") == nil {
		t.Fatal("certificate SAN is not bound to the requested address")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(leaf) {
		t.Fatal("could not trust the issued self-signed leaf")
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: "192.168.99.10"}); err != nil {
		t.Fatalf("the advertised leaf did not validate as a pinned trust anchor: %v", err)
	}
}

func TestClusterMihomoReceiptIsSavedBeforeEncryptedTransfer(t *testing.T) {
	var actions []string
	plan := clusterMihomoFacts{SourceReady: true, Revision: strings.Repeat("1", 64), Rules: 3, Subscriptions: 2, Route: "vpn"}
	var c *controller
	c = testController(t, func(_ context.Context, h host, op string, args map[string]any, dest any) error {
		actions = append(actions, op)
		row, ok := c.journal.get("test-transfer")
		if !ok || len(row.Receipts) != 1 || !strings.HasPrefix(row.Receipts[0].Token, "mihomo:") {
			t.Fatal("transfer began before rollback receipt was persisted")
		}
		switch op {
		case "cluster.mihomo.prepare":
			if h.ID != "b" {
				t.Fatal("unexpected destination")
			}
			return mockJSON(dest, map[string]string{"certificate": "public"})
		case "cluster.mihomo.seal":
			if h.ID != "a" || args["revision"] != plan.Revision || args["certificate"] != "public" {
				t.Fatal("seal did not check the approved source and exact revision")
			}
			return mockJSON(dest, map[string]string{"envelope": "encrypted"})
		case "cluster.mihomo.import":
			if h.ID != "b" || args["envelope"] != "encrypted" {
				t.Fatal("unexpected profile payload")
			}
			return mockJSON(dest, map[string]any{"imported": true, "rules": 3, "subscriptions": 2, "route": "vpn"})
		default:
			t.Fatalf("unexpected RPC %s", op)
			return nil
		}
	})
	row := job{jobView: jobView{ID: "test-transfer"}}
	targets := [2]host{c.hosts["a"], c.hosts["b"]}
	if err := c.cloneClusterMihomo(context.Background(), targets, plan, &row); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(actions, []string{"cluster.mihomo.prepare", "cluster.mihomo.seal", "cluster.mihomo.import"}) {
		t.Fatalf("unexpected transfer phases: %v", actions)
	}
}

func TestClusterAdoptionGatesManagedCopyAndFakeIP(t *testing.T) {
	input := testClusterInput(t, "adopt")
	input.CopyMihomo = true
	if input.validate() == nil {
		t.Fatal("adopted live node accepted Mihomo transfer")
	}
	input.CopyMihomo, input.AdminVIP = false, true
	if err := input.validate(); err != nil {
		t.Fatalf("adopted live node rejected explicit dual admin install: %v", err)
	}
	input.AdminVIP, input.SyncFakeIP = false, true
	if input.validate() == nil {
		t.Fatal("adoption accepted Fake-IP synchronization without dual admin")
	}
}

func TestClusterGatewayDNSReplicationKeepsLegacyAndBindsStandbyAddress(t *testing.T) {
	for _, tt := range []struct {
		name        string
		dnsMode     string
		lan         bool
		wrongDNS    bool
		wantOptions map[string]any
	}{
		{name: "legacy", wantOptions: map[string]any{}},
		{name: "public", dnsMode: "public", wantOptions: map[string]any{}},
		{name: "wireguard-only", dnsMode: "fake-ip", wantOptions: map[string]any{"dns_mode": "fake-ip"}},
		{name: "lan", dnsMode: "fake-ip", lan: true, wantOptions: map[string]any{"dns_mode": "fake-ip", "lan_address": "192.168.2.12"}},
		{name: "changed-client-dns", dnsMode: "fake-ip", wrongDNS: true, wantOptions: map[string]any{"dns_mode": "fake-ip"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			input := testClusterInput(t, "create")
			const profileDNS = "10.77.0.1"
			var operations []string
			var controller *controller
			controller = testController(t, func(_ context.Context, node host, op string, args map[string]any, dest any) error {
				operations = append(operations, node.ID+":"+op)
				switch op {
				case "gateway.inventory":
					state := map[string]any{"enabled": true, "interface": input.Interface, "status": "active", "lan_dns": tt.lan}
					if tt.dnsMode != "" {
						state["dns_mode"] = tt.dnsMode
					}
					if tt.dnsMode == "fake-ip" {
						state["dns_address"] = profileDNS
						if tt.wrongDNS && node.ID == "b" {
							state["dns_address"] = "10.77.0.3"
						}
					}
					return mockJSON(dest, state)
				case "gateway.preview", "gateway.apply":
					want := maps.Clone(tt.wantOptions)
					want["interface"] = input.Interface
					if op == "gateway.apply" {
						token, _ := args["token"].(string)
						row, ok := controller.journal.get("test-gateway")
						if !ok || len(row.Receipts) != 1 || row.Receipts[0].Token != "gateway:"+token || token == "" {
							t.Fatal("gateway changed before rollback receipt was persisted")
						}
						want["revision"], want["token"] = "expected-revision", token
					}
					if node.ID != "b" || !maps.Equal(args, want) {
						t.Fatalf("%s received %v, want %v on standby", op, args, want)
					}
					return mockJSON(dest, map[string]any{"revision": "expected-revision", "token": args["token"]})
				default:
					t.Fatalf("unexpected RPC %s", op)
					return nil
				}
			})
			gateway, err := controller.clusterGateway(context.Background(), controller.hosts["a"], input.Interface)
			if err != nil {
				t.Fatal(err)
			}
			if tt.dnsMode == "" && gateway.DNSMode != "public" {
				t.Fatal("missing source DNS mode did not preserve public behavior")
			}
			row := job{jobView: jobView{ID: "test-gateway"}}
			err = controller.cloneClusterGateway(context.Background(), controller.hosts["b"], input, gateway, &row)
			if (err != nil) != tt.wrongDNS {
				t.Fatalf("unexpected DNS confirmation result: %v", err)
			}
			if want := []string{"a:gateway.inventory", "b:gateway.preview", "b:gateway.apply", "b:gateway.inventory"}; !slices.Equal(operations, want) {
				t.Fatalf("unexpected gateway phases %v, want %v", operations, want)
			}
		})
	}
}
