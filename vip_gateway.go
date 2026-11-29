package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	vipBackendHeader = "X-NX-HA-Backend"
	vipOriginHeader  = "X-NX-HA-VIP"
	vipTLSFileLimit  = 64 << 10
	vipProbeTimeout  = 1500 * time.Millisecond
)

type vipBackendConfig struct {
	Address string `json:"address"`
	TLSCert string `json:"tls_cert"`
}

type vipGatewayConfig struct {
	Listen         string             `json:"listen"`
	TLSCert        string             `json:"tls_cert"`
	TLSKey         string             `json:"tls_key"`
	Backends       []vipBackendConfig `json:"backends"`
	AllowedClients []netip.Prefix     `json:"allowed_clients"`
	AllowWrites    bool               `json:"allow_writes,omitempty"`
}

var vipClientNetworks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

func parseVIPAddress(value string) (netip.AddrPort, error) {
	address, err := netip.ParseAddrPort(value)
	if err != nil || address.String() != value || !address.Addr().Is4() ||
		!address.Addr().IsPrivate() || address.Port() < 1024 {
		return netip.AddrPort{}, errors.New("expected a private IPv4 address with a non-privileged port")
	}
	return address, nil
}

func parseVIPGatewayConfig(raw []byte) (vipGatewayConfig, error) {
	var config vipGatewayConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&config); err != nil || dec.Decode(new(any)) != io.EOF {
		return config, errors.New("invalid VIP gateway configuration")
	}
	front, err := parseVIPAddress(config.Listen)
	if err != nil || !filepath.IsAbs(config.TLSCert) || !filepath.IsAbs(config.TLSKey) {
		return config, errors.New("VIP gateway requires a private IPv4 listen address and absolute TLS paths")
	}
	if len(config.Backends) != 2 {
		return config, errors.New("VIP gateway requires exactly two backends, local first")
	}
	seen := map[netip.Addr]bool{front.Addr(): true}
	for _, b := range config.Backends {
		target, err := parseVIPAddress(b.Address)
		if err != nil || seen[target.Addr()] || !filepath.IsAbs(b.TLSCert) {
			return config, errors.New("VIP gateway backends require two separate real IPs and absolute certificate paths")
		}
		seen[target.Addr()] = true
	}
	if len(config.AllowedClients) == 0 || len(config.AllowedClients) > 32 {
		return config, errors.New("VIP gateway requires between 1 and 32 allowed client networks")
	}
	for _, prefix := range config.AllowedClients {
		allowed := false
		for _, private := range vipClientNetworks {
			if prefix == prefix.Masked() && prefix.Bits() >= private.Bits() && private.Contains(prefix.Addr()) {
				allowed = true
				break
			}
		}
		if !allowed {
			return config, errors.New("VIP gateway clients must be in explicit private IPv4 networks")
		}
	}
	return config, nil
}

func loadVIPGatewayConfig(filename string) (vipGatewayConfig, error) {
	if !filepath.IsAbs(filename) {
		return vipGatewayConfig{}, errors.New("VIP gateway configuration requires an absolute path")
	}
	info, err := os.Lstat(filename)
	if err != nil || info.Mode().Perm()&0007 != 0 {
		return vipGatewayConfig{}, errors.New("VIP gateway configuration must be private")
	}
	data, err := readTrustedFile(filename, 32<<10)
	if err != nil {
		return vipGatewayConfig{}, fmt.Errorf("read VIP gateway configuration: %w", err)
	}
	return parseVIPGatewayConfig(data)
}

func loadVIPGatewayCertificate(config vipGatewayConfig) (tls.Certificate, error) {
	info, err := os.Lstat(config.TLSKey)
	if err != nil || info.Mode().Perm()&0007 != 0 {
		return tls.Certificate{}, errors.New("VIP TLS key must be private")
	}
	private, err := readTrustedFile(config.TLSKey, vipTLSFileLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("read VIP TLS key: %w", err)
	}
	defer clear(private)
	cert, err := readTrustedFile(config.TLSCert, vipTLSFileLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("read VIP TLS certificate: %w", err)
	}
	pair, err := tls.X509KeyPair(cert, private)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("load VIP TLS key pair: %w", err)
	}
	if pair.Leaf == nil {
		pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("parse VIP TLS certificate: %w", err)
		}
	}
	address := netip.MustParseAddrPort(config.Listen).Addr().String()
	now := time.Now()
	if pair.Leaf.VerifyHostname(address) != nil || now.Before(pair.Leaf.NotBefore) || now.After(pair.Leaf.NotAfter) {
		return tls.Certificate{}, errors.New("VIP TLS certificate must cover the VIP and be currently valid")
	}
	return pair, nil
}

type vipBackend struct {
	address   string
	role      string
	transport http.RoundTripper
	write     http.RoundTripper
}

func vipPinnedTLS(cert *x509.Certificate, expectedIP string) (*tls.Config, error) {
	now := time.Now()
	if cert.VerifyHostname(expectedIP) != nil || now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return nil, errors.New("backend TLS certificate must cover the backend IP and be currently valid")
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    roots,
		ServerName: expectedIP,
		VerifyConnection: func(connection tls.ConnectionState) error {
			if len(connection.PeerCertificates) == 0 ||
				subtle.ConstantTimeCompare(connection.PeerCertificates[0].Raw, cert.Raw) != 1 {
				return errors.New("backend TLS leaf certificate does not match its pin")
			}
			return nil
		},
	}, nil
}

func loadVIPBackend(config vipBackendConfig, role string) (vipBackend, error) {
	raw, err := readTrustedFile(config.TLSCert, vipTLSFileLimit)
	if err != nil {
		return vipBackend{}, fmt.Errorf("read %s backend TLS certificate: %w", role, err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return vipBackend{}, fmt.Errorf("%s backend TLS certificate must be PEM", role)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return vipBackend{}, fmt.Errorf("parse %s backend TLS certificate: %w", role, err)
	}
	address := netip.MustParseAddrPort(config.Address).Addr().String()
	pinned, err := vipPinnedTLS(cert, address)
	if err != nil {
		return vipBackend{}, fmt.Errorf("%s backend: %w", role, err)
	}
	dialer := &net.Dialer{Timeout: time.Second, KeepAlive: 30 * time.Second}
	if role == "local" {
		dialer.LocalAddr = &net.TCPAddr{IP: net.ParseIP(address)}
	}
	transport := &http.Transport{
		DialContext:            dialer.DialContext,
		TLSClientConfig:        pinned,
		ForceAttemptHTTP2:      true,
		TLSHandshakeTimeout:    vipProbeTimeout,
		ResponseHeaderTimeout:  25 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
		MaxIdleConnsPerHost:    8,
		IdleConnTimeout:        30 * time.Second,
	}
	write := transport.Clone()
	write.ResponseHeaderTimeout = 9 * time.Minute
	return vipBackend{address: config.Address, role: role, transport: transport, write: write}, nil
}

func (b vipBackend) ready(ctx context.Context, writable bool) bool {
	ctx, cancel := context.WithTimeout(ctx, vipProbeTimeout)
	defer cancel()
	path := "/ha/health"
	if writable {
		path = "/ha/ready"
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+b.address+path, nil)
	if err != nil {
		return false
	}
	resp, err := b.transport.RoundTrip(request)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusNoContent
}

type vipFailoverTransport struct {
	backends [2]vipBackend
	writable bool
}

func (p vipFailoverTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	for index, backend := range p.backends {
		if r.Method == http.MethodPost && index != 0 {
			break
		}
		if !backend.ready(r.Context(), p.writable) {
			continue
		}
		target := r.Clone(r.Context())
		target.URL.Scheme, target.URL.Host = "https", backend.address
		target.Host = backend.address
		transport := backend.transport
		if r.Method == http.MethodPost {
			target.Header.Del("Idempotency-Key")
			target.Header.Del("X-Idempotency-Key")
			if backend.write != nil {
				transport = backend.write
			}
		}
		response, err := transport.RoundTrip(target)
		if err != nil {
			continue
		}
		if response.StatusCode >= 500 && r.Method != http.MethodPost {
			_ = response.Body.Close()
			continue
		}
		response.Header.Set(vipBackendHeader, backend.role)
		return response, nil
	}
	return nil, errors.New("no healthy backend")
}

func vipWriteRoute(path string) bool {
	if path == "/api/plans" || path == "/api/probe" {
		return true
	}
	for _, route := range [][2]string{{"/api/plans/", "/apply"}, {"/api/jobs/", "/rollback"}} {
		id, ok := strings.CutPrefix(path, route[0])
		if !ok {
			continue
		}
		id, ok = strings.CutSuffix(id, route[1])
		if ok && len(id) == 26 && strings.Trim(id, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") == "" {
			return true
		}
	}
	return false
}

func vipRoute(path string) bool {
	switch path {
	case "/", "/ui/style.css", "/ui/app.js", "/health", "/.well-known/nx-addon.json",
		"/api/hosts", "/api/cluster", "/api/jobs":
		return true
	}
	hostPath, ok := strings.CutPrefix(path, "/api/hosts/")
	if !ok {
		return false
	}
	id, ok := strings.CutSuffix(hostPath, "/inventory")
	return ok && idPattern.MatchString(id)
}

func vipClientAllowed(addr string, allowed []netip.Prefix) bool {
	client, err := netip.ParseAddrPort(addr)
	if err != nil {
		return false
	}
	for _, prefix := range allowed {
		if prefix.Contains(client.Addr().Unmap()) {
			return true
		}
	}
	return false
}

func vipBodyless(r *http.Request) bool {
	if r.ContentLength > 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 {
		return false
	}
	if r.Body == nil || r.Body == http.NoBody {
		return true
	}
	// HTTP/2 can provide a stream body even when the request has no payload.
	var first [1]byte
	_, err := io.ReadFull(r.Body, first[:])
	return err == io.EOF && len(r.Trailer) == 0
}

func vipGatewayHandler(config vipGatewayConfig, backends [2]vipBackend) http.Handler {
	proxy := &httputil.ReverseProxy{
		Transport: vipFailoverTransport{backends: backends, writable: config.AllowWrites},
		Rewrite: func(p *httputil.ProxyRequest) {
			// Only the listener can determine the client address. Forwarding headers
			// are stripped by ReverseProxy and are not populated here.
			p.Out.Header.Del(vipBackendHeader)
			p.Out.Header.Del(vipOriginHeader)
			if config.AllowWrites {
				p.Out.Header.Set(vipOriginHeader, config.Listen)
			}
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			replyError(w, http.StatusServiceUnavailable, errors.New("Админка временно недоступна на обеих APU"))
		},
	}
	return security(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != config.Listen || !vipClientAllowed(r.RemoteAddr, config.AllowedClients) {
			replyError(w, http.StatusForbidden, errors.New("Админка доступна из разрешённой приватной сети"))
			return
		}
		write := config.AllowWrites && r.Method == http.MethodPost
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !write {
			w.Header().Set("Allow", "GET, HEAD")
			replyError(w, http.StatusMethodNotAllowed, errors.New("Админка работает в режиме чтения"))
			return
		}
		if r.URL.IsAbs() || r.URL.EscapedPath() != r.URL.Path ||
			(write && !vipWriteRoute(r.URL.Path)) || (!write && !vipRoute(r.URL.Path)) {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Upgrade") != "" || (!write && !vipBodyless(r)) {
			replyError(w, http.StatusBadRequest, errors.New("Ожидался запрос чтения без тела"))
			return
		}
		if write {
			origin := r.Header.Get("Origin")
			if r.Header.Get("X-NX-Network-Admin") != "1" || (origin != "" && origin != "https://"+config.Listen) {
				replyError(w, http.StatusForbidden, errors.New("Запрос должен исходить из админки VIP"))
				return
			}
			if r.Body == nil {
				r.Body = http.NoBody
			}
			r.Body = http.MaxBytesReader(w, r.Body, 65536)
		} else {
			r.Body = http.NoBody
			r.ContentLength = 0
		}
		proxy.ServeHTTP(w, r)
	}))
}

func runVIPGateway(configPath string, check bool) error {
	config, err := loadVIPGatewayConfig(configPath)
	if err != nil {
		return err
	}
	front, err := loadVIPGatewayCertificate(config)
	if err != nil {
		return err
	}
	var backends [2]vipBackend
	for i, role := range [2]string{"local", "peer"} {
		backends[i], err = loadVIPBackend(config.Backends[i], role)
		if err != nil {
			return err
		}
	}
	if check {
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	listener, err := listenVIPGateway(ctx, config.Listen)
	if err != nil {
		return err
	}
	defer listener.Close()
	server := &http.Server{
		Handler: vipGatewayHandler(config, backends),
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{front},
		},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      9 * time.Minute,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		<-ctx.Done()
		limit, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if server.Shutdown(limit) != nil {
			_ = server.Close()
		}
	}()
	if err := server.ServeTLS(listener, "", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-closed
	return nil
}
