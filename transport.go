package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const agentPath = "/usr/local/sbin/nx-network-agent"

var (
	idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	sshName   = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	dnsName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)
	errRPC    = errors.New("Не удалось подтвердить результат операции на хосте")
)

type host struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	Kind       string `json:"kind"`
	Transport  string `json:"transport"`
	Address    string `json:"address,omitempty"`
	User       string `json:"user,omitempty"`
	Port       int    `json:"port,omitempty"`
	Key        string `json:"key_file,omitempty"`
	KnownHosts string `json:"known_hosts,omitempty"`
}

type clusterConfig struct {
	Hosts     []string `json:"hosts"`
	Interface string   `json:"interface"`
	VIP       string   `json:"vip,omitempty"`
}

type settings struct {
	Listen          string        `json:"listen"`
	TLSCert         string        `json:"tls_cert"`
	TLSKey          string        `json:"tls_key"`
	Username        string        `json:"username"`
	PasswordHash    string        `json:"password_hash"`
	StateDir        string        `json:"state_dir"`
	ReadOnly        bool          `json:"read_only,omitempty"`
	VIPWriteAddress string        `json:"vip_write_address,omitempty"`
	Hosts           []host        `json:"hosts"`
	Cluster         clusterConfig `json:"cluster"`
}

func privateConfig(filename string) (settings, error) {
	var cfg settings
	info, err := os.Lstat(filename)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0007 != 0 {
		return cfg, errors.New("configuration must be a private regular file")
	}
	file, err := os.Open(filename)
	if err != nil {
		return cfg, err
	}
	defer file.Close()
	dec := json.NewDecoder(io.LimitReader(file, 65537))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, errors.New("invalid controller configuration")
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return cfg, errors.New("unexpected controller configuration data")
	}
	return cfg, cfg.validate()
}

func (cfg settings) validate() error {
	host, port, err := net.SplitHostPort(cfg.Listen)
	ip, ipErr := netip.ParseAddr(host)
	number, portErr := strconv.Atoi(port)
	if err != nil || ipErr != nil || portErr != nil || number < 1024 || number > 65535 ||
		!(ip.IsPrivate() || ip.IsLoopback()) {
		return errors.New("listen must specify a private or loopback IP and a non-privileged port")
	}
	if !filepath.IsAbs(cfg.StateDir) || !filepath.IsAbs(cfg.TLSCert) || !filepath.IsAbs(cfg.TLSKey) ||
		!sshName.MatchString(cfg.Username) || len(cfg.Hosts) < 1 || len(cfg.Hosts) > 32 {
		return errors.New("controller paths, administrator and host inventory are required")
	}
	seen := map[string]bool{}
	locals := 0
	for _, h := range cfg.Hosts {
		if !idPattern.MatchString(h.ID) || seen[h.ID] || len(h.Label) > 96 ||
			(h.Kind != "apu" && h.Kind != "linux") {
			return errors.New("host IDs must be unique and each host must have a supported kind")
		}
		seen[h.ID] = true
		if h.Transport == "local" {
			locals++
			continue
		}
		if h.Transport != "ssh" || !sshName.MatchString(h.User) ||
			!(net.ParseIP(h.Address) != nil || dnsName.MatchString(h.Address)) ||
			h.Port < 1 || h.Port > 65535 || !filepath.IsAbs(h.Key) || !filepath.IsAbs(h.KnownHosts) {
			return errors.New("SSH hosts require a validated address, port, identity and pinned host keys")
		}
	}
	if locals > 1 {
		return errors.New("use only one local host entry")
	}
	c := cfg.Cluster
	if len(c.Hosts) != 0 && (len(c.Hosts) != 2 || !seen[c.Hosts[0]] || !seen[c.Hosts[1]] ||
		c.Hosts[0] == c.Hosts[1] || !interfaceName.MatchString(c.Interface)) {
		return errors.New("cluster requires two distinct enrolled hosts and an interface")
	}
	if cfg.VIPWriteAddress != "" {
		vip, vipErr := parseVIPAddress(cfg.VIPWriteAddress)
		if vipErr != nil || len(c.Hosts) != 2 || vip.Addr().String() != c.VIP ||
			int(vip.Port()) != number || vip.Addr() == ip || locals != 1 || cfg.ReadOnly {
			return errors.New("writable VIP must identify the configured two-node cluster")
		}
	}
	return nil
}

type rpcFunc func(context.Context, host, string, map[string]any, any) error

type agentFailure struct{ reason string }

func (e agentFailure) Error() string { return e.reason }

type uncertainAgentResult struct{ token string }

func (e uncertainAgentResult) Error() string { return errRPC.Error() }
func (e uncertainAgentResult) Unwrap() error { return errRPC }

type boundedOutput struct {
	bytes.Buffer
	limit int
}

func (buf *boundedOutput) Write(p []byte) (int, error) {
	limit := buf.limit
	if limit == 0 {
		limit = 1 << 20
	}
	if buf.Len()+len(p) > limit {
		return 0, errors.New("host response exceeds limit")
	}
	return buf.Buffer.Write(p)
}

func callAgent(ctx context.Context, h host, op string, args map[string]any, dest any) error {
	limit := 18 * time.Second
	if op == "mihomo.install.apply" || op == "cluster.mihomo.import" || op == "cluster.update.install" {
		limit = 4 * time.Minute
	} else if op == "cluster.ha.rollback" {
		limit = 45 * time.Second
	} else if op == "mihomo.rules.apply" || op == "mihomo.domain.apply" ||
		op == "mihomo.provider.apply" || op == "mihomo.provider.preview" ||
		op == "mihomo.rollback" || op == "mihomo.subscription.apply" ||
		op == "mihomo.subscription.preview" || op == "gateway.apply" || op == "gateway.rollback" {
		limit = 90 * time.Second
	} else if strings.HasPrefix(op, "cluster.") && op != "cluster.inspect" {
		limit = 90 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	if args == nil {
		args = map[string]any{}
	}
	payload, err := json.Marshal(map[string]any{"version": 1, "op": op, "args": args})
	if err != nil {
		return err
	}
	var cmd *exec.Cmd
	if h.Transport == "local" {
		cmd = exec.CommandContext(ctx, "/usr/bin/sudo", "-n", agentPath)
	} else {
		cmd = exec.CommandContext(ctx, "/usr/bin/ssh", "-F", "/dev/null", "-T",
			"-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
			"-o", "GlobalKnownHostsFile=/dev/null", "-o", "UserKnownHostsFile="+h.KnownHosts,
			"-o", "PasswordAuthentication=no", "-o", "ClearAllForwardings=yes",
			"-o", "ConnectTimeout=6", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2",
			"-i", h.Key, "-p", strconv.Itoa(h.Port), "--", h.User+"@"+h.Address, "nx-network-agent-v1")
	}
	cmd.Stdin = bytes.NewReader(payload)
	var output boundedOutput
	if op == "cluster.mihomo.seal" {
		output.limit = 3*1024*1024 + 65536
	}
	cmd.Stdout = &output
	cmd.WaitDelay = 2 * time.Second
	err = cmd.Run()
	var reply struct {
		OK            bool            `json:"ok"`
		Uncertain     bool            `json:"uncertain"`
		Error         string          `json:"error"`
		Result        json.RawMessage `json:"result"`
		RecoveryToken string          `json:"recovery_token"`
	}
	if json.Unmarshal(output.Bytes(), &reply) != nil || (err != nil && reply.OK) {
		return errRPC
	}
	if reply.Uncertain {
		return uncertainAgentResult{token: reply.RecoveryToken}
	}
	if !reply.OK {
		if reply.Error != "" && len(reply.Error) <= 300 {
			return agentFailure{reply.Error}
		}
		return errRPC
	}
	if err = json.Unmarshal(reply.Result, dest); err != nil {
		return errRPC
	}
	return nil
}
