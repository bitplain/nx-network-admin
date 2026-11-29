package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const vipConfigFixture = `{
	"listen": "192.168.40.10:9443",
	"tls_cert": "/etc/example/vip.crt",
	"tls_key": "/etc/example/vip.key",
	"backends": [
		{"address": "192.168.40.11:9443", "tls_cert": "/etc/example/first.crt"},
		{"address": "192.168.40.12:9443", "tls_cert": "/etc/example/second.crt"}
	],
	"allowed_clients": ["192.168.40.0/24", "10.180.0.0/24"]
}`

func TestVIPGatewayRequiresExplicitPrivateConfiguration(t *testing.T) {
	config, err := parseVIPGatewayConfig([]byte(vipConfigFixture))
	if err != nil || config.Listen != "192.168.40.10:9443" || len(config.Backends) != 2 {
		t.Fatalf("failed to load valid configuration: %v", err)
	}
	for name, broken := range map[string]string{
		"public vip":          strings.Replace(vipConfigFixture, "192.168.40.10:9443", "8.8.8.8:9443", 1),
		"backend loop":        strings.Replace(vipConfigFixture, "192.168.40.11:9443", "192.168.40.10:9444", 1),
		"duplicate backend":   strings.Replace(vipConfigFixture, "192.168.40.12:9443", "192.168.40.11:9444", 1),
		"public client range": strings.Replace(vipConfigFixture, "10.180.0.0/24", "0.0.0.0/0", 1),
		"mixed client range":  strings.Replace(vipConfigFixture, "10.180.0.0/24", "192.0.0.0/8", 1),
		"typo":                strings.Replace(vipConfigFixture, "allowed_clients", "allow_clients", 1),
		"trailing object":     vipConfigFixture + "{}",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseVIPGatewayConfig([]byte(broken)); err == nil {
				t.Fatal("unsafe configuration accepted")
			}
		})
	}
}

func vipTestCertificate(t *testing.T, serial int64) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "vip test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, cert
}

type vipBackendFixture struct {
	backend vipBackend
	server  *httptest.Server
	locked  atomic.Bool
	fails   atomic.Bool
	probes  atomic.Int64
	reads   atomic.Int64
}

func startVIPBackendFixture(t *testing.T, role string, serial int64, wrongPin bool) *vipBackendFixture {
	t.Helper()
	f := new(vipBackendFixture)
	f.locked.Store(true)
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ha/health" {
			f.probes.Add(1)
			if r.Header.Get("Authorization") != "" {
				t.Error("readiness probe forwarded client credentials")
			}
			if f.locked.Load() {
				w.WriteHeader(http.StatusNoContent)
			} else {
				http.NotFound(w, r)
			}
			return
		}
		f.reads.Add(1)
		for _, name := range []string{vipBackendHeader, "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
			if r.Header.Get(name) != "" {
				t.Errorf("untrusted %s reached backend", name)
			}
		}
		if r.Header.Get("Authorization") != "Basic c2FtcGxl" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if f.fails.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set(vipBackendHeader, "forged")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(role))
	}))
	keys, cert := vipTestCertificate(t, serial)
	f.server.TLS = &tls.Config{Certificates: []tls.Certificate{keys}}
	f.server.StartTLS()
	t.Cleanup(f.server.Close)
	if wrongPin {
		_, cert = vipTestCertificate(t, serial+10)
	}
	pinned, err := vipPinnedTLS(cert, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	f.backend = vipBackend{address: f.server.Listener.Addr().String(), role: role, transport: &http.Transport{TLSClientConfig: pinned}}
	return f
}

func requestThroughVIP(front http.Handler, method, path, source, host, auth string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	r.Host, r.RemoteAddr = host, source
	r.Header.Set("Authorization", auth)
	r.Header.Set(vipBackendHeader, "spoofed")
	r.Header.Set("Forwarded", "for=10.180.0.8")
	r.Header.Set("X-Forwarded-For", "10.180.0.8")
	r.Header.Set("X-Forwarded-Host", host)
	r.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	front.ServeHTTP(w, r)
	return w
}

func TestVIPGatewayResponseSelection(t *testing.T) {
	local := startVIPBackendFixture(t, "local", 1, false)
	peer := startVIPBackendFixture(t, "peer", 2, false)
	config := vipGatewayConfig{Listen: "192.168.40.10:9443", AllowedClients: []netip.Prefix{netip.MustParsePrefix("10.180.0.0/24")}}
	front := vipGatewayHandler(config, [2]vipBackend{local.backend, peer.backend})
	send := func(auth string) *httptest.ResponseRecorder {
		return requestThroughVIP(front, "GET", "/api/hosts/test-node/inventory?view=observer", "10.180.0.2:53210", config.Listen, auth)
	}
	pass := "Basic c2FtcGxl"
	got := send(pass)
	if got.Code != 200 || got.Header().Get(vipBackendHeader) != "local" || got.Body.String() != "local" || peer.probes.Load() != 0 {
		t.Fatalf("healthy local backend was not used: %#v", got.Result())
	}
	got = send("bad credentials")
	if got.Code != http.StatusUnauthorized || peer.probes.Load() != 0 {
		t.Fatal("authentication rejection was retried on the peer")
	}
	for _, tc := range []struct {
		name         string
		setup        func()
		reachesLocal bool
	}{
		{"service error", func() { local.fails.Store(true) }, true},
		{"write unlocked", func() { local.locked.Store(false) }, false},
		{"service stopped", local.server.Close, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.setup()
			before := local.reads.Load()
			got := send(pass)
			if got.Code != 200 || got.Header().Get(vipBackendHeader) != "peer" || got.Body.String() != "peer" {
				t.Fatalf("failed to route to peer: %#v", got.Result())
			}
			if (local.reads.Load() != before) != tc.reachesLocal {
				t.Fatal("unexpected authenticated request to the local backend")
			}
		})
	}
	peer.server.Close()
	got = send(pass)
	if got.Code != http.StatusServiceUnavailable || got.Header().Get(vipBackendHeader) != "" {
		t.Fatal("no backend availability was not reported as 503")
	}
}

func TestVIPGatewayRejectsUnsafeRequestsAndWrongTLSPin(t *testing.T) {
	local := startVIPBackendFixture(t, "local", 4, true)
	peer := startVIPBackendFixture(t, "peer", 5, false)
	config := vipGatewayConfig{Listen: "192.168.40.10:9443", AllowedClients: []netip.Prefix{netip.MustParsePrefix("10.180.0.0/24")}}
	front := vipGatewayHandler(config, [2]vipBackend{local.backend, peer.backend})
	for _, tc := range []struct {
		method, path, source, host string
		want                       int
	}{
		{"POST", "/api/plans", "10.180.0.2:1000", config.Listen, 405},
		{"DELETE", "/api/plans", "10.180.0.2:1000", config.Listen, 405},
		{"GET", "/nx/setup", "10.180.0.2:1000", config.Listen, 404},
		{"GET", "/api/hosts/%2e%2e/inventory", "10.180.0.2:1000", config.Listen, 404},
		{"GET", "/api/hosts", "192.168.4.5:1000", config.Listen, 403},
		{"GET", "/api/hosts", "10.180.0.2:1000", "192.168.40.11:9443", 403},
	} {
		got := requestThroughVIP(front, tc.method, tc.path, tc.source, tc.host, "Basic c2FtcGxl")
		if got.Code != tc.want || local.probes.Load() != 0 || peer.probes.Load() != 0 {
			t.Fatalf("%v reached backend or had wrong status: %d", tc, got.Code)
		}
	}
	got := requestThroughVIP(front, "HEAD", "/health", "10.180.0.2:1000", config.Listen, "Basic c2FtcGxl")
	if got.Code != 200 || got.Header().Get(vipBackendHeader) != "peer" || local.probes.Load() != 0 || peer.reads.Load() != 1 {
		t.Fatal("wrong TLS pin reached backend or healthy peer was not used")
	}
}

func TestVIPGatewayHTTP2ReadsMustBeBodyless(t *testing.T) {
	local := startVIPBackendFixture(t, "local", 7, false)
	vip := vipGatewayConfig{
		Listen:         "192.168.40.10:9443",
		AllowedClients: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
	}
	front := httptest.NewUnstartedServer(vipGatewayHandler(vip, [2]vipBackend{local.backend, local.backend}))
	front.EnableHTTP2 = true
	front.StartTLS()
	defer front.Close()

	for _, test := range []struct {
		name   string
		method string
		body   io.Reader
		status int
	}{
		{"empty GET", http.MethodGet, nil, http.StatusOK},
		{"empty HEAD", http.MethodHead, nil, http.StatusOK},
		{"GET with declared payload", http.MethodGet, strings.NewReader("payload"), http.StatusBadRequest},
		{"GET with undeclared payload", http.MethodGet, io.NopCloser(strings.NewReader("payload")), http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			req, err := http.NewRequest(test.method, front.URL+"/health", test.body)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = vip.Listen
			req.Header.Set("Authorization", "Basic c2FtcGxl")
			probes := local.probes.Load()
			resp, err := front.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.ProtoMajor != 2 || resp.StatusCode != test.status {
				t.Fatalf("received %s %d, want HTTP/2 %d", resp.Proto, resp.StatusCode, test.status)
			}
			if test.status == http.StatusBadRequest && local.probes.Load() != probes {
				t.Fatal("payload-bearing read reached the backend")
			}
		})
	}
}
