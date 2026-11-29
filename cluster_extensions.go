package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type clusterMihomoFacts struct {
	SourceReady   bool   `json:"source_ready"`
	Revision      string `json:"revision"`
	Rules         int    `json:"rules"`
	Subscriptions int    `json:"subscriptions"`
	Route         string `json:"route"`
}

type clusterGatewayFacts struct {
	Enabled    bool   `json:"enabled"`
	Interface  string `json:"interface"`
	Status     string `json:"status"`
	DNSMode    string `json:"dns_mode"`
	DNSAddress string `json:"dns_address"`
	LANDNS     bool   `json:"lan_dns"`
}

func (c *controller) clusterProfile(ctx context.Context, local host, iface string) (clusterMihomoFacts, clusterGatewayFacts, error) {
	var facts clusterMihomoFacts
	if err := c.rpc(ctx, local, "cluster.mihomo.inspect", nil, &facts); err != nil {
		return facts, clusterGatewayFacts{}, err
	}
	if !facts.SourceReady || len(facts.Revision) != 64 || facts.Rules < 0 || facts.Subscriptions < 0 {
		return facts, clusterGatewayFacts{}, errors.New("Для переноса нужен рабочий Mihomo, установленный аддоном")
	}
	transferGateway, err := c.clusterGateway(ctx, local, iface)
	return facts, transferGateway, err
}

func (c *controller) clusterGateway(ctx context.Context, local host, iface string) (clusterGatewayFacts, error) {
	var gateway clusterGatewayFacts
	if err := c.rpc(ctx, local, "gateway.inventory", nil, &gateway); err != nil {
		return clusterGatewayFacts{}, err
	}
	if gateway.Interface != iface {
		return clusterGatewayFacts{}, nil
	}
	if !gateway.Enabled || gateway.Status != "active" {
		return clusterGatewayFacts{}, errors.New("Перед переносом проверьте работающий маршрут WireGuard через Mihomo")
	}
	if gateway.DNSMode == "" {
		gateway.DNSMode = "public"
	}
	if gateway.DNSMode != "fake-ip" && (gateway.DNSMode != "public" || gateway.LANDNS) {
		return clusterGatewayFacts{}, errors.New("Шлюз сообщил неподдерживаемый режим DNS")
	}
	if gateway.DNSMode == "fake-ip" {
		address, err := netip.ParseAddr(gateway.DNSAddress)
		if err != nil || !address.Is4() || address.IsUnspecified() || address.IsLoopback() || address.IsMulticast() {
			return clusterGatewayFacts{}, errors.New("Шлюз не подтвердил IPv4-адрес Fake-IP DNS для клиентов WireGuard")
		}
	}
	return gateway, nil
}

func (c *controller) clusterReceipt(row *job, h host, operation, token string) error {
	row.Receipts = append(row.Receipts, receipt{h.ID, operation + ":" + token})
	if err := c.journal.save(*row); err != nil {
		return errors.New("Журнал не подтвердил подготовку изменения кластера")
	}
	return nil
}

func (c *controller) cloneClusterMihomo(ctx context.Context, targets [2]host, expected clusterMihomoFacts, row *job) error {
	token := clusterToken()
	if err := c.clusterReceipt(row, targets[1], "mihomo", token); err != nil {
		return err
	}
	var key struct {
		Certificate string `json:"certificate"`
	}
	if err := c.rpc(ctx, targets[1], "cluster.mihomo.prepare", map[string]any{"token": token}, &key); err != nil {
		return err
	}
	var packet struct {
		Envelope string `json:"envelope"`
	}
	if err := c.rpc(ctx, targets[0], "cluster.mihomo.seal", map[string]any{
		"certificate": key.Certificate, "revision": expected.Revision,
	}, &packet); err != nil {
		return err
	}
	var result struct {
		Imported bool `json:"imported"`
		clusterMihomoFacts
	}
	if err := c.rpc(ctx, targets[1], "cluster.mihomo.import", map[string]any{
		"token": token, "envelope": packet.Envelope,
	}, &result); err != nil {
		return err
	}
	if !result.Imported || result.Rules != expected.Rules || result.Subscriptions != expected.Subscriptions ||
		result.Route != expected.Route {
		return errors.New("Резерв не подтвердил профиль, подписки и правила Mihomo")
	}
	return nil
}

func (c *controller) cloneClusterGateway(ctx context.Context, standby host, input clusterInput, gateway clusterGatewayFacts, row *job) error {
	args := map[string]any{"interface": input.Interface}
	if gateway.DNSMode == "fake-ip" {
		args["dns_mode"] = gateway.DNSMode
		if gateway.LANDNS {
			args["lan_address"] = input.Address
		}
	}
	var preview struct {
		Revision string `json:"revision"`
	}
	if err := c.rpc(ctx, standby, "gateway.preview", args, &preview); err != nil {
		return err
	}
	token := clusterToken()
	if err := c.clusterReceipt(row, standby, "gateway", token); err != nil {
		return err
	}
	var result struct {
		Token string `json:"token"`
	}
	args["revision"], args["token"] = preview.Revision, token
	if err := c.rpc(ctx, standby, "gateway.apply", args, &result); err != nil {
		return err
	}
	if result.Token != token {
		return errRPC
	}
	actual, err := c.clusterGateway(ctx, standby, input.Interface)
	if err != nil {
		return err
	}
	if !actual.Enabled || actual.DNSMode != gateway.DNSMode || actual.LANDNS != gateway.LANDNS {
		return errors.New("Резерв не подтвердил ожидаемый режим DNS шлюза")
	}
	if gateway.DNSMode == "fake-ip" && actual.DNSAddress != gateway.DNSAddress {
		return errors.New("На резерве изменился адрес DNS для выданных профилей WireGuard")
	}
	return nil
}

type clusterAdminBackend struct {
	port uint16
	leaf []byte
	host ssh.PublicKey
}

const primaryHostKeyPath = "/etc/ssh/ssh_host_ed25519_key.pub"
const clusterFakeIPKernel = "/opt/nx-network-admin/mihomo-ha"

func clusterFakeIPPackage() ([]byte, error) {
	kernel, err := readTrustedFile(clusterFakeIPKernel, 60<<20)
	if err != nil || !bytes.HasPrefix(kernel, []byte("\x7fELF")) {
		return nil, errors.New("В проверенном пакете нет ядра для совместного Fake-IP")
	}
	return kernel, nil
}

func (p clusterInput) primarySSHPort() int {
	if p.PrimarySSHPort == 0 {
		return 22
	}
	return p.PrimarySSHPort
}

func (c *controller) clusterAdminURL(p clusterInput) string {
	listen, err := netip.ParseAddrPort(c.cfg.Listen)
	if err != nil {
		return ""
	}
	return "https://" + net.JoinHostPort(p.VIP, strconv.Itoa(int(listen.Port()))) + "/"
}

func (c *controller) clusterPrimaryBackend(ctx context.Context, p clusterInput) (clusterAdminBackend, error) {
	bind, err := netip.ParseAddrPort(c.cfg.Listen)
	if err != nil || bind.Addr().String() != p.PrimaryAddress {
		return clusterAdminBackend{}, errors.New("Для общего HTTPS-адреса аддон должен слушать реальный IPv4 первого узла")
	}
	leaf, err := readTrustedFile(c.cfg.TLSCert, vipTLSFileLimit)
	if err != nil {
		return clusterAdminBackend{}, errors.New("Сертификат первого аддона недоступен")
	}
	block, _ := pem.Decode(leaf)
	if block == nil || block.Type != "CERTIFICATE" {
		return clusterAdminBackend{}, errors.New("Сертификат первого аддона должен быть в формате PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return clusterAdminBackend{}, errors.New("Некорректный сертификат первого аддона")
	}
	if _, err := vipPinnedTLS(cert, p.PrimaryAddress); err != nil {
		return clusterAdminBackend{}, errors.New("Сертификат первого аддона должен действовать для его реального IPv4")
	}
	raw, err := readTrustedFile(primaryHostKeyPath, 4096)
	if err != nil {
		return clusterAdminBackend{}, errors.New("На первом узле отсутствует серверный ключ SSH Ed25519")
	}
	key, err := parseHostKey(string(raw))
	if err != nil {
		return clusterAdminBackend{}, err
	}
	presented, err := probeHostKey(ctx, p.PrimaryAddress, p.primarySSHPort())
	if err != nil || !bytes.Equal(key.Marshal(), presented.Marshal()) {
		return clusterAdminBackend{}, errors.New("SSH по реальному адресу первого узла не предъявил локальный ключ хоста")
	}
	return clusterAdminBackend{port: bind.Port(), leaf: leaf, host: key}, nil
}

const checkStandbyAdmin = `/usr/bin/python3 -c '
import hashlib,json,platform,stat,sys
from pathlib import Path
base = Path("/etc/nx-network-admin")
config = base / "controller.json"
for path in (Path("/etc/nx-network-vip"), Path("/var/lib/nx-network-agent/cluster-ha.json")):
    if path.exists() or path.is_symlink():
        sys.exit(1)
sites = (base, Path("/usr/local/sbin/nx-network-admin"), Path("/etc/systemd/system/nx-network-admin.service"))
result = {"arch": platform.machine(), "revision": "", "certificate": ""}
if any(path.exists() or path.is_symlink() for path in sites):
    if sys.argv[1] != "adopt":
        sys.exit(1)
    def read(path, limit):
        st = path.lstat()
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022
                or not 0 < st.st_size <= limit):
            sys.exit(1)
        return path.read_bytes()
    raw = read(config, 65536)
    data = json.loads(raw)
    if data["listen"] != sys.argv[2] or data["state_dir"] != "/var/lib/nx-network-admin":
        sys.exit(1)
    cert = read(Path(data["tls_cert"]), 32768)
    read(Path(data["tls_key"]), 32768)
    result.update(revision=hashlib.sha256(raw + cert).hexdigest(),certificate=cert.decode("ascii"))
print(json.dumps(result))
' `

type clusterStandbyAdmin struct {
	Arch        string `json:"arch"`
	Revision    string `json:"revision"`
	Certificate string `json:"certificate"`
}

func (c *controller) clusterAdminPreflight(ctx context.Context, p clusterInput, signer ssh.Signer) (clusterStandbyAdmin, error) {
	var standby clusterStandbyAdmin
	primary, err := c.clusterPrimaryBackend(ctx, p)
	if err != nil {
		return standby, err
	}
	raw, err := runEnrollmentSSH(ctx, p, signer, checkStandbyAdmin+strings.Join([]string{
		p.Mode, net.JoinHostPort(p.Address, strconv.Itoa(int(primary.port))),
	}, " "), nil)
	if err != nil || json.Unmarshal(raw, &standby) != nil {
		return standby, errors.New("Проверьте конфигурацию резервной админки. При подключении готовой пары она должна слушать реальный IPv4 на том же порту")
	}
	expected := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
	if expected == "" || standby.Arch != expected {
		return standby, errors.New("Для автоматического развёртывания двух админок архитектуры узлов должны совпадать")
	}
	if standby.Revision != "" {
		block, _ := pem.Decode([]byte(standby.Certificate))
		if block == nil || block.Type != "CERTIFICATE" {
			return standby, errors.New("Некорректный сертификат резервной админки")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return standby, errors.New("Некорректный сертификат резервной админки")
		}
		if _, err := vipPinnedTLS(cert, p.Address); err != nil {
			return standby, errors.New("Сертификат резервной админки должен действовать для её реального IPv4")
		}
	}
	return standby, nil
}

func clusterCertificate(address string) (certPEM, privatePEM []byte, fingerprint string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, "", err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "NX Network Admin"},
		IPAddresses: []net.IP{net.ParseIP(address)}, NotBefore: now.Add(-5 * time.Minute),
		NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, "", err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, "", err
	}
	defer clear(private)
	digest := sha256.Sum256(cert)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), hex.EncodeToString(digest[:]), nil
}

type clusterAdminReplica struct {
	Token           string `json:"token"`
	VIP             string `json:"vip"`
	Primary         string `json:"primary"`
	Standby         string `json:"standby"`
	Port            uint16 `json:"port"`
	PrimaryPort     int    `json:"primary_ssh_port"`
	Interface       string `json:"interface"`
	PrimaryID       string `json:"primary_id"`
	PrimaryLabel    string `json:"primary_label"`
	StandbyLabel    string `json:"standby_label"`
	Username        string `json:"username"`
	PasswordHash    string `json:"password_hash"`
	PrimaryHost     string `json:"primary_host_key"`
	PeerKey         string `json:"peer_key"`
	PrimaryLeaf     string `json:"primary_leaf"`
	StandbyLeaf     string `json:"standby_leaf"`
	StandbyKey      string `json:"standby_key"`
	VIPCert         string `json:"vip_cert"`
	VIPKey          string `json:"vip_key"`
	BinaryDigest    string `json:"binary_digest"`
	FakeIPToken     string `json:"fakeip_token,omitempty"`
	MihomoDigest    string `json:"mihomo_digest,omitempty"`
	Adopt           bool   `json:"adopt,omitempty"`
	StandbyRevision string `json:"standby_revision,omitempty"`
	PrimaryPublic   string `json:"primary_public,omitempty"`
}

const runReplicaInstall = `/bin/sh -c 'set -eu
umask 077
dir=$(mktemp -d /var/tmp/nx-network-replica.XXXXXXXX)
trap "rm -rf -- $dir" EXIT
trap "exit 1" HUP INT TERM
cd "$dir"
tar --no-same-owner --no-same-permissions -xf -
mkdir trusted
tar --no-same-owner --no-same-permissions -xzf bundle.tar.gz -C trusted
(cd trusted && sha256sum -c --status SHA256SUMS)
/usr/bin/python3 -E -s -B "$dir/trusted/host/cluster_ha.py" "$dir"
'`

func installAdminReplica(ctx context.Context, p clusterInput, signer ssh.Signer, cfg clusterAdminReplica, binary, bundle, kernel []byte) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	defer clear(raw)
	var payload bytes.Buffer
	archive := tar.NewWriter(&payload)
	defer func() { clear(payload.Bytes()) }()
	files := []struct {
		name string
		data []byte
	}{{"replica.json", raw}, {"nx-network-admin", binary}, {"bundle.tar.gz", bundle}}
	if len(kernel) != 0 {
		files = append(files, struct {
			name string
			data []byte
		}{"mihomo-ha", kernel})
	}
	for _, entry := range files {
		if err = archive.WriteHeader(&tar.Header{Name: entry.name, Mode: 0600, Size: int64(len(entry.data))}); err != nil {
			return err
		}
		if _, err = archive.Write(entry.data); err != nil {
			return err
		}
	}
	if err = archive.Close(); err != nil {
		return err
	}
	_, err = runEnrollmentSSH(ctx, p, signer, runReplicaInstall, &payload)
	return err
}

func (c *controller) installClusterAdmin(ctx context.Context, plan *clusterDraft, targets [2]host, row *job) (string, error) {
	p := plan.Desired
	primary, err := c.clusterPrimaryBackend(ctx, p)
	if err != nil {
		return "", err
	}
	binary, err := readTrustedFile("/usr/local/sbin/nx-network-admin", 40<<20)
	if err != nil {
		return "", errors.New("На первом узле нет доверенного исполняемого файла аддона")
	}
	bundle, err := readTrustedFile(clusterBundlePath, 2<<20)
	if err != nil {
		return "", errors.New("На первом узле нет доверенного пакета для второй админки")
	}
	var kernel []byte
	var cacheToken, kernelDigest string
	if plan.Gateway.DNSMode == "fake-ip" || p.SyncFakeIP {
		kernel, err = clusterFakeIPPackage()
		if err != nil {
			return "", err
		}
		digest := sha256.Sum256(kernel)
		kernelDigest = hex.EncodeToString(digest[:])
		var secret [32]byte
		if _, err := rand.Read(secret[:]); err != nil {
			return "", err
		}
		cacheToken = hex.EncodeToString(secret[:])
		clear(secret[:])
	}
	var standbyCert, standbyKey []byte
	var primaryPublic string
	if p.Mode == "adopt" {
		standbyAdmin, err := c.clusterAdminPreflight(ctx, p, plan.Signer)
		if err != nil {
			return "", err
		}
		if standbyAdmin.Revision != plan.StandbyRevision {
			return "", errors.New("Конфигурация резервной админки изменилась после предпросмотра")
		}
		_, primaryPublic, err = createStandbyIdentity(c.cfg.StateDir, p)
		if err != nil {
			return "", err
		}
		standbyCert = []byte(standbyAdmin.Certificate)
	}
	if len(standbyCert) == 0 {
		standbyCert, standbyKey, _, err = clusterCertificate(p.Address)
		if err != nil {
			return "", err
		}
	}
	defer clear(standbyKey)
	vipCert, vipKey, fingerprint, err := clusterCertificate(p.VIP)
	if err != nil {
		return "", err
	}
	defer clear(vipKey)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	defer clear(private)
	block, err := ssh.MarshalPrivateKey(private, "nx-network-admin-standby")
	if err != nil {
		return "", err
	}
	defer clear(block.Bytes)
	key := pem.EncodeToMemory(block)
	defer clear(key)
	peerKey, err := ssh.NewPublicKey(public)
	if err != nil {
		return "", err
	}
	standbyToken := clusterToken()
	if err := c.clusterReceipt(row, targets[1], "ha", standbyToken); err != nil {
		return "", err
	}
	signed := sha256.Sum256(binary)
	primaryLabel := targets[0].Label
	if primaryLabel == "" {
		primaryLabel = targets[0].ID
	}
	if err := installAdminReplica(ctx, p, plan.Signer, clusterAdminReplica{
		Token: standbyToken, VIP: p.VIP, Primary: p.PrimaryAddress, Standby: p.Address, Port: primary.port,
		PrimaryPort: p.primarySSHPort(), Interface: p.Interface, PrimaryID: targets[0].ID,
		PrimaryLabel: primaryLabel, StandbyLabel: targets[1].Label, Username: c.cfg.Username,
		PasswordHash: c.cfg.PasswordHash, PrimaryHost: authorizedKey(primary.host), PeerKey: string(key),
		PrimaryLeaf: string(primary.leaf), StandbyLeaf: string(standbyCert), StandbyKey: string(standbyKey),
		VIPCert: string(vipCert), VIPKey: string(vipKey), BinaryDigest: hex.EncodeToString(signed[:]),
		FakeIPToken: cacheToken, MihomoDigest: kernelDigest,
		Adopt: p.Mode == "adopt", StandbyRevision: plan.StandbyRevision, PrimaryPublic: primaryPublic,
	}, binary, bundle, kernel); err != nil {
		return "", fmt.Errorf("Установка аддона на резерве: %w", err)
	}
	primaryToken := clusterToken()
	if err := c.clusterReceipt(row, targets[0], "ha", primaryToken); err != nil {
		return "", err
	}
	var result struct {
		Installed bool `json:"installed"`
	}
	primaryArgs := map[string]any{
		"token": primaryToken, "vip": p.VIP, "primary": p.PrimaryAddress, "standby": p.Address,
		"port": primary.port, "interface": p.Interface, "primary_leaf": string(primary.leaf),
		"standby_leaf": string(standbyCert), "vip_cert": string(vipCert), "vip_key": string(vipKey),
		"peer_public": authorizedKey(peerKey),
	}
	if cacheToken != "" {
		primaryArgs["fakeip_token"] = cacheToken
	}
	if p.Mode == "adopt" {
		primaryArgs["adopt"] = true
	}
	if err := c.rpc(ctx, targets[0], "cluster.ha.install", primaryArgs, &result); err != nil {
		return "", fmt.Errorf("Подключение общего HTTPS-адреса: %w", err)
	}
	if !result.Installed {
		return "", errRPC
	}
	if cacheToken != "" {
		for _, i := range [2]int{1, 0} {
			token := [2]string{primaryToken, standbyToken}[i]
			var activated struct {
				Active bool `json:"activated"`
			}
			if err := c.rpc(ctx, targets[i], "cluster.ha.activate", map[string]any{"token": token}, &activated); err != nil {
				return "", fmt.Errorf("Включение совместного Fake-IP: %w", err)
			}
			if !activated.Active {
				return "", errRPC
			}
		}
	}
	if _, err := runEnrollmentSSH(ctx, p, plan.Signer,
		"/usr/bin/python3 /usr/local/lib/nx-network-agent/cluster_ha.py --verify-peer", nil); err != nil {
		return "", errors.New("Резервная админка не подтвердила доступ к инвентарю первого узла")
	}
	if err := confirmAdminVIP(ctx, c.clusterAdminURL(p), vipCert); err != nil {
		return "", err
	}
	return fingerprint, nil
}

func confirmAdminVIP(ctx context.Context, origin string, cert []byte) error {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(cert) || origin == "" {
		return errRPC
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	defer transport.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"health", nil)
	if err != nil {
		return errRPC
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	response, err := client.Do(req)
	if err == nil {
		_ = response.Body.Close()
		if response.StatusCode == http.StatusOK {
			return nil
		}
	}
	return errors.New("Общий HTTPS-адрес не подтвердил работоспособность аддона")
}
