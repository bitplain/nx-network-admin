package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	fakeIPPeerPath   = "/v1/fake-ip"
	fakeIPPeerLimit  = 650 * time.Millisecond
	fakeIPLocalLimit = 2 * time.Second
)

var errFakeIPPeerDown = errors.New("Fake-IP peer is unreachable")

type fakeIPBrokerConfig struct {
	Socket   string `json:"socket"`
	StateDir string `json:"state_dir"`
	Listen   string `json:"listen"`
	TLSCert  string `json:"tls_cert"`
	TLSKey   string `json:"tls_key"`
	Peer     string `json:"peer"`
	PeerCert string `json:"peer_cert"`
	Token    string `json:"token"`
	VIP      string `json:"vip"`
	Slot     int    `json:"slot"`
}

func parseFakeIPBrokerConfig(raw []byte) (fakeIPBrokerConfig, error) {
	cfg := fakeIPBrokerConfig{Slot: -1}
	if err := decodeFakeIPJSON(raw, &cfg); err != nil {
		return cfg, errors.New("invalid Fake-IP broker configuration")
	}
	for _, path := range []string{cfg.Socket, cfg.StateDir, cfg.TLSCert, cfg.TLSKey, cfg.PeerCert} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
			return cfg, errors.New("Fake-IP file paths must be absolute")
		}
	}
	listen, listenErr := parseVIPAddress(cfg.Listen)
	peer, peerErr := parseVIPAddress(cfg.Peer)
	if listenErr != nil || peerErr != nil || !realLANAddress(cfg.VIP) || listen.Addr() == peer.Addr() ||
		listen.Addr().String() == cfg.VIP || peer.Addr().String() == cfg.VIP {
		return cfg, errors.New("Fake-IP broker requires two real LAN addresses and a distinct VIP")
	}
	if cfg.Slot != 0 && cfg.Slot != 1 {
		return cfg, errors.New("Fake-IP broker requires allocation slot 0 or 1")
	}
	token, err := hex.DecodeString(cfg.Token)
	if err != nil || len(token) != 32 || hex.EncodeToString(token) != cfg.Token {
		return cfg, errors.New("Fake-IP broker requires a 32-byte hexadecimal peer token")
	}
	return cfg, nil
}

func loadFakeIPBrokerConfig(filename string) (fakeIPBrokerConfig, error) {
	if !filepath.IsAbs(filename) {
		return fakeIPBrokerConfig{}, errors.New("Fake-IP broker configuration path must be absolute")
	}
	info, err := os.Lstat(filename)
	if err != nil || info.Mode().Perm()&0007 != 0 {
		return fakeIPBrokerConfig{}, errors.New("Fake-IP broker configuration must be private")
	}
	raw, err := readTrustedFile(filename, 32<<10)
	if err != nil {
		return fakeIPBrokerConfig{}, err
	}
	defer clear(raw)
	return parseFakeIPBrokerConfig(raw)
}

func fakeIPBrokerTLS(cfg fakeIPBrokerConfig) (*tls.Config, *tls.Config, error) {
	local, err := loadVIPGatewayCertificate(vipGatewayConfig{Listen: cfg.Listen, TLSCert: cfg.TLSCert, TLSKey: cfg.TLSKey})
	if err != nil {
		return nil, nil, err
	}
	raw, err := readTrustedFile(cfg.PeerCert, vipTLSFileLimit)
	if err != nil {
		return nil, nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, nil, errors.New("Fake-IP peer certificate must be PEM")
	}
	peer, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, err
	}
	if bytes.Equal(local.Certificate[0], peer.Raw) {
		return nil, nil, errors.New("Fake-IP nodes must have separate certificates")
	}
	peerAddress := netip.MustParseAddrPort(cfg.Peer).Addr().String()
	client, err := vipPinnedTLS(peer, peerAddress)
	if err != nil {
		return nil, nil, err
	}
	client.Certificates = []tls.Certificate{local}
	server := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{local},
		ClientAuth:   tls.RequireAnyClientCert,
		VerifyConnection: func(state tls.ConnectionState) error {
			now := time.Now()
			if len(state.PeerCertificates) == 0 || subtle.ConstantTimeCompare(state.PeerCertificates[0].Raw, peer.Raw) != 1 ||
				now.Before(peer.NotBefore) || now.After(peer.NotAfter) {
				return errors.New("Fake-IP peer certificate rejected")
			}
			return nil
		},
	}
	return server, client, nil
}

type fakeIPMessage struct {
	Op    string `json:"op,omitempty"`
	Host  string `json:"host,omitempty"`
	IP    string `json:"ip,omitempty"`
	Error string `json:"error,omitempty"`
}

type fakeIPExchange func(context.Context, fakeIPMessage) (fakeIPMessage, error)

func fakeIPPeerClient(cfg fakeIPBrokerConfig, secured *tls.Config) fakeIPExchange {
	dialer := net.Dialer{Timeout: fakeIPPeerLimit / 2}
	transport := &http.Transport{
		TLSClientConfig:        secured,
		TLSHandshakeTimeout:    fakeIPPeerLimit / 2,
		MaxResponseHeaderBytes: fakeIPMessageMax,
		DisableKeepAlives:      true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, address)
			if err != nil {
				return nil, errFakeIPPeerDown
			}
			return conn, nil
		},
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return func(ctx context.Context, req fakeIPMessage) (fakeIPMessage, error) {
		var reply fakeIPMessage
		ctx, cancel := context.WithTimeout(ctx, fakeIPPeerLimit)
		defer cancel()
		data, err := json.Marshal(req)
		if err != nil {
			return reply, err
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+cfg.Peer+fakeIPPeerPath, bytes.NewReader(data))
		if err != nil {
			return reply, err
		}
		request.Header.Set("Authorization", "Bearer "+cfg.Token)
		request.Header.Set("Content-Type", "application/json")
		response, err := client.Do(request)
		if err != nil {
			return reply, err
		}
		defer response.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(response.Body, fakeIPMessageMax+1))
		if err != nil || response.StatusCode != http.StatusOK || len(raw) > fakeIPMessageMax ||
			decodeFakeIPJSON(raw, &reply) != nil || reply.Error != "" || reply.Op != "" {
			return fakeIPMessage{}, errors.New("Fake-IP peer rejected the request")
		}
		return reply, nil
	}
}

type fakeIPBroker struct {
	ledger    *fakeIPLedger
	exchange  fakeIPExchange
	ownsVIP   func() bool
	confirmed sync.Map
}

func (b *fakeIPBroker) allocate(ctx context.Context, host string) (fakeIPMessage, error) {
	if !validFakeIPHost(host) {
		return fakeIPMessage{}, errors.New("invalid Fake-IP host name")
	}
	row, created, err := b.ledger.allocate(host, b.ownsVIP())
	if err != nil {
		return fakeIPMessage{}, err
	}
	index, _ := fakeIPIndex(row.IP)
	_, confirmed := b.confirmed.Load(row.IP)
	if index/fakeIPHalf == b.ledger.slot && !confirmed {
		// Persist locally before replication. If the peer accepts the write but the
		// response is lost, the same mapping is retried without reusing the address.
		ack, err := b.exchange(ctx, fakeIPMessage{Op: "replicate", IP: row.IP.String(), Host: row.Host})
		switch {
		case err == nil && ack.IP == row.IP.String() && ack.Host == row.Host:
			b.confirmed.Store(row.IP, true)
		case errors.Is(err, errFakeIPPeerDown) && b.ownsVIP():
			// An isolated owner can still issue addresses in its dedicated half.
		default:
			return fakeIPMessage{}, errors.New("Fake-IP peer did not acknowledge the alias")
		}
	}
	if created && !b.ownsVIP() {
		return fakeIPMessage{}, errors.New("VIP ownership changed while allocating Fake-IP")
	}
	return fakeIPMessage{IP: row.IP.String()}, nil
}

func parseFakeIP(raw string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(raw)
	if _, ok := fakeIPIndex(ip); err != nil || !ok || ip.String() != raw {
		return netip.Addr{}, errors.New("address is outside the usable Fake-IP range")
	}
	return ip, nil
}

func (b *fakeIPBroker) reverse(ctx context.Context, rawIP string) (fakeIPMessage, error) {
	ip, err := parseFakeIP(rawIP)
	if err != nil {
		return fakeIPMessage{}, err
	}
	if host, found := b.ledger.find(ip); found {
		return fakeIPMessage{Host: host}, nil
	}
	reply, err := b.exchange(ctx, fakeIPMessage{Op: "reverse", IP: rawIP})
	if err != nil {
		return fakeIPMessage{}, err
	}
	if reply.IP == "" && reply.Host == "" {
		return fakeIPMessage{}, nil
	}
	if reply.IP != rawIP || !validFakeIPHost(reply.Host) {
		return fakeIPMessage{}, errors.New("Fake-IP peer returned an invalid alias")
	}
	if err := b.ledger.importAlias(fakeIPAlias{IP: ip, Host: reply.Host}); err != nil {
		return fakeIPMessage{}, err
	}
	return fakeIPMessage{Host: reply.Host}, nil
}

func (b *fakeIPBroker) peerRequest(req fakeIPMessage) (fakeIPMessage, error) {
	ip, err := parseFakeIP(req.IP)
	if err != nil || req.Error != "" {
		return fakeIPMessage{}, errors.New("invalid Fake-IP peer request")
	}
	switch {
	case req.Op == "replicate":
		if index, _ := fakeIPIndex(ip); index/fakeIPHalf == b.ledger.slot {
			return fakeIPMessage{}, errors.New("peer cannot replicate into the local Fake-IP allocation range")
		}
		if err := b.ledger.importAlias(fakeIPAlias{IP: ip, Host: req.Host}); err != nil {
			return fakeIPMessage{}, err
		}
		return fakeIPMessage{IP: req.IP, Host: req.Host}, nil
	case req.Op == "reverse" && req.Host == "":
		// Only this node's durable state is consulted. Never forward peer lookups.
		if host, found := b.ledger.find(ip); found {
			return fakeIPMessage{IP: req.IP, Host: host}, nil
		}
		return fakeIPMessage{}, nil
	default:
		return fakeIPMessage{}, errors.New("invalid Fake-IP peer operation")
	}
}

func (b *fakeIPBroker) peerHandler(token string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.RequestURI() != fakeIPPeerPath {
			http.NotFound(w, r)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, fakeIPMessageMax))
		var request fakeIPMessage
		if err != nil || decodeFakeIPJSON(raw, &request) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply, err := b.peerRequest(request)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply)
	}
}

func (b *fakeIPBroker) localRequest(ctx context.Context, request fakeIPMessage) (fakeIPMessage, error) {
	if request.Error == "" {
		switch {
		case request.Op == "allocate" && request.IP == "":
			return b.allocate(ctx, request.Host)
		case request.Op == "reverse" && request.Host == "":
			return b.reverse(ctx, request.IP)
		}
	}
	return fakeIPMessage{}, errors.New("invalid local Fake-IP request")
}

func (b *fakeIPBroker) serveLocal(ctx context.Context, listener net.Listener) error {
	var handlers sync.WaitGroup
	defer handlers.Wait()
	slots := make(chan struct{}, 64)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		handlers.Go(func() {
			defer func() { <-slots }()
			defer conn.Close()
			deadline := time.Now().Add(fakeIPLocalLimit)
			_ = conn.SetDeadline(deadline)
			line, err := bufio.NewReaderSize(conn, fakeIPMessageMax).ReadSlice('\n')
			var request fakeIPMessage
			if err != nil || decodeFakeIPJSON(line, &request) != nil {
				return
			}
			callCtx, cancel := context.WithDeadline(ctx, deadline)
			defer cancel()
			reply, err := b.localRequest(callCtx, request)
			if err != nil {
				reply = fakeIPMessage{Error: "Fake-IP mapping unavailable"}
			}
			_ = json.NewEncoder(conn).Encode(reply)
		})
	}
}

func listenFakeIPUnix(path string) (*net.UnixListener, error) {
	info, err := os.Lstat(path)
	if err == nil {
		meta, ok := info.Sys().(*syscall.Stat_t)
		if !ok || info.Mode()&os.ModeSocket == 0 || meta.Uid != uint32(os.Geteuid()) {
			return nil, errors.New("unexpected file at the Fake-IP socket path")
		}
		probe, probeErr := net.DialTimeout("unix", path, 200*time.Millisecond)
		if probeErr == nil {
			_ = probe.Close()
			return nil, errors.New("Fake-IP socket is already accepting connections")
		}
		if !errors.Is(probeErr, syscall.ECONNREFUSED) || os.Remove(path) != nil {
			return nil, errors.New("could not safely remove the stale Fake-IP socket")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0660); err != nil {
		_ = listener.Close()
		return nil, err
	}
	return listener, nil
}

func ownsFakeIPVIP(vip string) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, address := range addrs {
		if raw, _, _ := strings.Cut(address.String(), "/"); raw == vip {
			return true
		}
	}
	return false
}

func runFakeIPBroker(configPath string, check bool) error {
	cfg, err := loadFakeIPBrokerConfig(configPath)
	if err != nil {
		return err
	}
	if err := validateFakeIPDir(filepath.Dir(cfg.Socket), 0027); err != nil {
		return fmt.Errorf("Fake-IP runtime directory: %w", err)
	}
	if err := validateFakeIPDir(cfg.StateDir, 0077); err != nil {
		return fmt.Errorf("Fake-IP state directory: %w", err)
	}
	serverTLS, clientTLS, err := fakeIPBrokerTLS(cfg)
	if err != nil || check {
		return err
	}
	ledger, err := openFakeIPLedger(cfg.StateDir, cfg.Slot)
	if err != nil {
		return err
	}
	defer ledger.file.Close()
	local, err := listenFakeIPUnix(cfg.Socket)
	if err != nil {
		return err
	}
	defer local.Close()
	peer, err := net.Listen("tcp4", cfg.Listen)
	if err != nil {
		return err
	}
	defer peer.Close()
	b := &fakeIPBroker{ledger: ledger, exchange: fakeIPPeerClient(cfg, clientTLS), ownsVIP: func() bool {
		return ownsFakeIPVIP(cfg.VIP)
	}}
	server := &http.Server{Handler: b.peerHandler(cfg.Token), TLSConfig: serverTLS,
		MaxHeaderBytes: fakeIPMessageMax, ReadHeaderTimeout: time.Second,
		ReadTimeout: time.Second, WriteTimeout: time.Second}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	errorsCh := make(chan error, 2)
	go func() { errorsCh <- server.ServeTLS(peer, "", "") }()
	go func() { errorsCh <- b.serveLocal(ctx, local) }()
	waitFor := 2
	select {
	case <-ctx.Done():
	case err = <-errorsCh:
		waitFor--
	}
	cancel()
	_ = local.Close()
	shutdown, stop := context.WithTimeout(context.Background(), fakeIPLocalLimit)
	defer stop()
	if server.Shutdown(shutdown) != nil {
		_ = server.Close()
	}
	for range waitFor {
		<-errorsCh
	}
	return err
}
