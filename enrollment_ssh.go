package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	clusterBundlePath  = "/opt/nx-network-admin/cluster-bundle.tar.gz"
	clusterInspectPath = "/usr/local/lib/nx-network-agent/cluster.py"
	maxEnrollmentKey   = 16384
)

func parseHostKey(raw string) (ssh.PublicKey, error) {
	line := strings.TrimSpace(raw)
	if len(line) == 0 || len(line) > 4096 || strings.ContainsAny(line, "\r\n") {
		return nil, errors.New("Нужен один подтверждённый публичный ключ SSH")
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || key.Type() != ssh.KeyAlgoED25519 || len(options) != 0 || len(rest) != 0 {
		return nil, errors.New("Ожидался ключ хоста SSH формата ssh-ed25519")
	}
	return key, nil
}

func authorizedKey(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

func parseEnrollmentSigner(raw string) (ssh.Signer, error) {
	if len(raw) == 0 || len(raw) > maxEnrollmentKey {
		return nil, errors.New("Нужен временный приватный ключ SSH размером до 16 КиБ")
	}
	signer, err := ssh.ParsePrivateKey([]byte(strings.TrimSpace(raw) + "\n"))
	if err != nil {
		return nil, errors.New("Не удалось прочитать приватный ключ SSH без парольной фразы")
	}
	return signer, nil
}

func probeHostKey(ctx context.Context, address string, port int) (ssh.PublicKey, error) {
	if !realLANAddress(address) || port < 1 || port > 65535 {
		return nil, errors.New("Укажите реальный приватный IPv4 и порт SSH")
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	var discovered ssh.PublicKey
	config := &ssh.ClientConfig{
		User:              "nx-network-probe",
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			discovered = key
			return errors.New("stop after identifying the host")
		},
	}
	client, _ := connectSSH(ctx, address, port, config)
	if client != nil {
		_ = client.Close()
	}
	if discovered == nil {
		return nil, errors.New("Не удалось получить ключ ssh-ed25519 по указанному адресу")
	}
	return discovered, nil
}

func connectSSH(ctx context.Context, address string, port int, config *ssh.ClientConfig) (*ssh.Client, error) {
	dial := net.Dialer{Timeout: 7 * time.Second}
	dest := net.JoinHostPort(address, strconv.Itoa(port))
	conn, err := dial.DialContext(ctx, "tcp", dest)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	clientConn, channels, requests, err := ssh.NewClientConn(conn, dest, config)
	stop()
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(clientConn, channels, requests), nil
}

func runEnrollmentSSH(ctx context.Context, p clusterInput, signer ssh.Signer, command string, input io.Reader) ([]byte, error) {
	serverKey, err := parseHostKey(p.HostKey)
	if err != nil {
		return nil, err
	}
	config := &ssh.ClientConfig{
		User:              p.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		HostKeyCallback:   ssh.FixedHostKey(serverKey),
	}
	client, err := connectSSH(ctx, p.Address, p.Port, config)
	if err != nil {
		return nil, errors.New("Не удалось выполнить SSH-вход с подтверждённым ключом хоста")
	}
	defer client.Close()
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()
	session, err := client.NewSession()
	if err != nil {
		return nil, errors.New("Не удалось открыть SSH-сеанс на резервном узле")
	}
	defer session.Close()
	if p.User != "root" {
		command = "/usr/bin/sudo -n " + command
	}
	session.Stdin = input
	var stdout boundedOutput
	session.Stdout = &stdout
	if err := session.Run(command); err != nil {
		return nil, errors.New("Резервный узел не выполнил операцию. Проверьте root или sudo -n и доступность системных пакетов")
	}
	return stdout.Bytes(), nil
}

const inspectEnrollment = `/bin/sh -c 'set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
if test -x /usr/bin/python3; then exec /usr/bin/python3 - "$1" "$2" "$3" "$4"; fi
test "$5" = create
test -d /run/systemd/system
if command -v wg >/dev/null 2>&1; then exit 1; fi
for file in /etc/keepalived/keepalived.conf /etc/nx-network-agent/keepalived.conf /etc/systemd/system/nx-network-vrrp.service /var/lib/nx-network-agent/cluster.json "/etc/wireguard/$1.conf"; do
    test ! -e "$file" && test ! -L "$file" || exit 1
done
if systemctl is-active --quiet keepalived.service nx-network-vrrp.service; then exit 1; fi
printf "nxnet-standby-ip-v1\n"
ip -j address show
ip -j -4 route get "$4" from "$3"
' -- `

func inspectStandby(ctx context.Context, p clusterInput, signer ssh.Signer) (clusterFacts, error) {
	var facts clusterFacts
	raw, err := readTrustedFile(clusterInspectPath, 256<<10)
	if err != nil {
		return facts, errors.New("На первом узле недоступен пакет проверки кластера")
	}
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	cmd := inspectEnrollment + strings.Join([]string{p.Interface, p.VIP, p.Address, p.PrimaryAddress, p.Mode}, " ")
	output, err := runEnrollmentSSH(ctx, p, signer, cmd, bytes.NewReader(raw))
	if err != nil {
		return facts, err
	}
	if raw, ok := bytes.CutPrefix(output, []byte("nxnet-standby-ip-v1\n")); ok && p.Mode == "create" {
		return inspectEmptyStandby(p, raw)
	}
	if json.Unmarshal(output, &facts) != nil || facts.Revision == "" || len(facts.Revision) > 160 {
		return clusterFacts{}, errors.New("Резервный узел не подтвердил параметры кластера")
	}
	return facts, nil
}

func inspectEmptyStandby(p clusterInput, raw []byte) (clusterFacts, error) {
	var links []struct {
		Name    string   `json:"ifname"`
		Type    string   `json:"link_type"`
		Flags   []string `json:"flags"`
		Address []struct {
			Family string `json:"family"`
			IP     string `json:"local"`
			Bits   int    `json:"prefixlen"`
		} `json:"addr_info"`
	}
	var routes []struct {
		Device  string `json:"dev"`
		Gateway string `json:"gateway"`
	}
	failure := errors.New("Резервный узел без Python должен иметь свободный интерфейс и прямой маршрут к первому узлу в одной IPv4 LAN")
	dec := json.NewDecoder(bytes.NewReader(raw))
	if dec.Decode(&links) != nil || dec.Decode(&routes) != nil || dec.Decode(new(any)) != io.EOF || len(routes) != 1 || routes[0].Gateway != "" {
		return clusterFacts{}, failure
	}
	var name string
	for _, link := range links {
		if link.Name == p.Interface {
			return clusterFacts{}, failure
		}
		for _, addr := range link.Address {
			if addr.Family != "inet" {
				continue
			}
			if addr.IP == p.VIP {
				return clusterFacts{}, failure
			}
			if addr.IP != p.Address {
				continue
			}
			if name != "" || link.Name != routes[0].Device || !interfaceName.MatchString(link.Name) || link.Type != "ether" || !slices.Contains(link.Flags, "UP") || addr.Bits < 1 || addr.Bits > 30 {
				return clusterFacts{}, failure
			}
			network := netip.PrefixFrom(netip.MustParseAddr(p.Address), addr.Bits).Masked()
			first := network.Addr().As4()
			last := binary.BigEndian.Uint32(first[:]) | (uint32(1)<<(32-addr.Bits) - 1)
			for _, raw := range []string{p.Address, p.PrimaryAddress, p.VIP} {
				ip := netip.MustParseAddr(raw)
				ipBytes := ip.As4()
				if !network.Contains(ip) || ip == network.Addr() || binary.BigEndian.Uint32(ipBytes[:]) == last {
					return clusterFacts{}, failure
				}
			}
			name = link.Name
		}
	}
	if name == "" {
		return clusterFacts{}, failure
	}
	if !strings.HasPrefix(p.Interface, "wg-nx") {
		return clusterFacts{}, errors.New("Резервный узел без WireGuard может получить только интерфейс wg-nx, созданный аддоном")
	}
	visible := map[string]any{
		"vip_present": false, "vip_configured": false, "vip_iface": name,
		"wg_public_key": "", "wg_listen_port": 0, "wg_peers_digest": "", "wg_addresses": []string{},
		"keepalived_active": false, "supports_create": false, "supports_wg_clone": false, "supports_wg_import": true,
	}
	canonical, err := json.Marshal(map[string]any{"pair": p.arguments(false), "visible": visible, "stock": nil, "managed": nil})
	if err != nil {
		return clusterFacts{}, errRPC
	}
	fieldHash := sha256.Sum256(canonical)
	return clusterFacts{WGAddresses: []string{}, SupportsWGImport: true, Revision: hex.EncodeToString(fieldHash[:])}, nil
}

func clusterIdentityPaths(dir string, p clusterInput) (string, string) {
	key, _ := parseHostKey(p.HostKey)
	normalized := authorizedKey(key)
	sum := sha256.Sum256([]byte(net.JoinHostPort(p.Address, strconv.Itoa(p.Port)) + "\x00" + normalized))
	base := filepath.Join(dir, "cluster-"+hex.EncodeToString(sum[:12]))
	return base + ".key", base + ".known_hosts"
}

func createStandbyIdentity(dir string, p clusterInput) (host, string, error) {
	keyFile, knownHosts := clusterIdentityPaths(dir, p)
	target := host{ID: standbyID, Label: "Резервный узел · " + p.Address, Kind: "apu", Transport: "ssh",
		Address: p.Address, User: "nx-network-rpc", Port: p.Port, Key: keyFile, KnownHosts: knownHosts}
	raw, err := readPrivateFile(keyFile, maxEnrollmentKey)
	if errors.Is(err, os.ErrNotExist) {
		_, key, generateErr := ed25519.GenerateKey(rand.Reader)
		if generateErr != nil {
			return target, "", generateErr
		}
		block, encodeErr := ssh.MarshalPrivateKey(key, "nx-network-admin")
		if encodeErr != nil {
			return target, "", encodeErr
		}
		raw = pem.EncodeToMemory(block)
		if err := writePrivateFile(keyFile, raw); err != nil {
			return target, "", err
		}
	} else if err != nil {
		return target, "", err
	}
	signer, err := ssh.ParsePrivateKey(raw)
	clear(raw)
	if err != nil || signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return target, "", errors.New("invalid saved cluster identity")
	}
	key, err := parseHostKey(p.HostKey)
	if err != nil {
		return target, "", err
	}
	address := p.Address
	if p.Port != 22 {
		address = "[" + address + "]:" + strconv.Itoa(p.Port)
	}
	if err := writePrivateFile(knownHosts, []byte(address+" "+authorizedKey(key)+"\n")); err != nil {
		return target, "", err
	}
	return target, authorizedKey(signer.PublicKey()), nil
}

const installEnrollment = `/bin/sh -c 'set -eu
umask 077
dir=$(mktemp -d /var/tmp/nx-network-enroll.XXXXXXXX)
trap "rm -rf -- $dir" EXIT
trap "exit 1" HUP INT TERM
cd "$dir"
tar --no-same-owner --no-same-permissions -xf -
tar --no-same-owner --no-same-permissions -xzf bundle.tar.gz
sha256sum -c --status SHA256SUMS
if test -f create; then set -- --cluster-create; else set --; fi
if test -f gateway; then set -- "$@" --gateway-dependencies; fi
/bin/sh ./install-host.sh --mode ssh --policy policy.json --public-key-file controller.pub "$@"
'`

func enrollStandby(ctx context.Context, dir string, p clusterInput, signer ssh.Signer, enableGateway ...bool) (host, error) {
	raw, err := readTrustedFile(clusterBundlePath, 2<<20)
	if err != nil {
		return host{}, errors.New("На первом узле нет доверенного пакета для подключения резервной машины")
	}
	target, publicKey, err := createStandbyIdentity(dir, p)
	if err != nil {
		return host{}, errors.New("Не удалось создать ограниченный SSH-ключ для резервной машины")
	}
	create := p.Mode == "create"
	gateway := len(enableGateway) > 0 && enableGateway[0]
	scopes := []string{}
	if create {
		scopes = append(scopes, "wireguard")
	}
	if p.CopyMihomo {
		scopes = append(scopes, "mihomo")
	}
	wg := map[string]any{"interfaces": []string{p.Interface}, "cluster_vip": p.VIP}
	if gateway {
		wg["allow_gateway"] = true
	}
	policy, err := json.Marshal(map[string]any{
		"writes_enabled": create, "write_scopes": scopes,
		"wg":      wg,
		"mihomo":  map[string]any{"allow_install": p.CopyMihomo},
		"cluster": map[string]any{"allow_create": create},
	})
	if err != nil {
		return target, err
	}
	files := []struct {
		name    string
		content []byte
	}{
		{"policy.json", policy}, {"controller.pub", []byte(publicKey + "\n")}, {"bundle.tar.gz", raw},
	}
	if create {
		files = append(files, struct {
			name    string
			content []byte
		}{"create", nil})
	}
	if gateway {
		files = append(files, struct {
			name    string
			content []byte
		}{"gateway", nil})
	}
	var payload bytes.Buffer
	archive := tar.NewWriter(&payload)
	for _, file := range files {
		if err := archive.WriteHeader(&tar.Header{Name: file.name, Mode: 0600, Size: int64(len(file.content))}); err != nil {
			return target, err
		}
		if _, err := archive.Write(file.content); err != nil {
			return target, err
		}
	}
	if err := archive.Close(); err != nil {
		return target, err
	}
	if _, err := runEnrollmentSSH(ctx, p, signer, installEnrollment, &payload); err != nil {
		return target, err
	}
	return target, nil
}

func readLimitedFile(path string, max int64, trusted bool) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	expected := uint32(os.Geteuid())
	disallow := os.FileMode(0077)
	if trusted {
		expected, disallow = 0, 0022
	}
	meta, ok := info.Sys().(*syscall.Stat_t)
	if !ok || meta.Uid != expected || !info.Mode().IsRegular() || info.Mode().Perm()&disallow != 0 || info.Size() > max {
		return nil, errors.New("unexpected ownership, mode, or size")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(opened, info) {
		return nil, errors.New("file changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err == nil && int64(len(data)) > max {
		return nil, errors.New("file exceeds size limit")
	}
	return data, err
}

func readPrivateFile(path string, max int64) ([]byte, error) {
	return readLimitedFile(path, max, false)
}

func readTrustedFile(path string, max int64) ([]byte, error) {
	return readLimitedFile(path, max, true)
}

func writePrivateFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".cluster-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
