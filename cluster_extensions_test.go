package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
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

func TestClusterCannotCopyOrInstallAdminDuringAdoption(t *testing.T) {
	input := testClusterInput(t, "adopt")
	input.CopyMihomo = true
	if input.validate() == nil {
		t.Fatal("adopted live node accepted Mihomo transfer")
	}
	input.CopyMihomo, input.AdminVIP = false, true
	if input.validate() == nil {
		t.Fatal("adopted live node accepted dual admin install")
	}
}
