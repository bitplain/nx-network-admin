package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"
)

func testClusterInput(t *testing.T, mode string) clusterInput {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return clusterInput{
		Mode: mode, Address: "192.168.2.12", Port: 2222, User: "operator",
		HostKey: authorizedKey(key), PrimaryAddress: "192.168.2.11",
		VIP: "192.168.2.10", Interface: "wg-nx0", VRID: 51,
	}
}

func testPairFacts() (clusterFacts, clusterFacts) {
	common := clusterFacts{
		WGPublicKey:  base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
		WGListenPort: 51820, WGPeersDigest: "common", WGAddresses: []string{"10.6.0.1/24"},
		KeepalivedActive: true, VIPConfigured: true, Revision: "rev",
	}
	right := common
	common.VIPPresent = true
	return common, right
}

func TestClusterPreviewRejectsUnpinnedAndInvalidTargets(t *testing.T) {
	p := testClusterInput(t, "create")
	if err := p.validate(); err != nil {
		t.Fatal(err)
	}
	bad := []func(*clusterInput){
		func(p *clusterInput) { p.Address = "127.0.0.1" },
		func(p *clusterInput) { p.Address = "8.8.8.8" },
		func(p *clusterInput) { p.VIP = p.Address },
		func(p *clusterInput) { p.Interface = "wg$(id)" },
		func(p *clusterInput) { p.User = "-F" },
		func(p *clusterInput) { p.Port = 0 },
		func(p *clusterInput) { p.HostKey = "command=\"sh\" " + p.HostKey },
		func(p *clusterInput) { p.HostKey += "\n" + p.HostKey },
		func(p *clusterInput) { p.VRID = 256 },
	}
	for i, edit := range bad {
		changed := p
		edit(&changed)
		if err := changed.validate(); err == nil {
			t.Fatalf("invalid input %d got accepted", i)
		}
	}
}

func TestClusterPairModes(t *testing.T) {
	p := testClusterInput(t, "adopt")
	first, second := testPairFacts()
	if clone, err := validateClusterPair(p, first, second); err != nil || clone {
		t.Fatalf("existing matching cluster rejected: %v", err)
	}
	second.VIPPresent = true
	if _, err := validateClusterPair(p, first, second); err == nil {
		t.Fatal("split brain accepted")
	}
	second.VIPPresent = false
	second.WGPeersDigest = "drift"
	if _, err := validateClusterPair(p, first, second); err == nil {
		t.Fatal("different peers accepted")
	}

	p.Mode = "create"
	first.VIPPresent, first.SupportsCreate, first.SupportsWGClone = false, true, true
	second = clusterFacts{SupportsWGImport: true, Revision: "fresh"}
	if clone, err := validateClusterPair(p, first, second); err != nil || !clone {
		t.Fatalf("supported clean standby rejected: %v", err)
	}
	second.WGPublicKey = "unrelated"
	if _, err := validateClusterPair(p, first, second); err == nil {
		t.Fatal("overwriting existing standby interface accepted")
	}
}

func TestManagedClusterRejectsStandaloneWireGuardRollback(t *testing.T) {
	var calls []string
	c := testController(t, func(_ context.Context, h host, op string, _ map[string]any, _ any) error {
		calls = append(calls, h.ID+":"+op)
		return nil
	})
	c.enrolled.Store(&clusterEnrollment{
		Cluster: testClusterInput(t, "create"), LocalID: "a", Remote: host{ID: standbyID},
	})
	row := job{
		jobView:   jobView{ID: "before-enrollment", Kind: "wg.peer", Status: "done", Rollbackable: true},
		Interface: "wg-nx0",
		Revisions: map[string]string{"a": "rev-a"},
		Receipts:  []receipt{{Host: "a", Token: "token-a"}},
	}
	if err := c.journal.save(row); err != nil {
		t.Fatal(err)
	}
	if _, err := c.rollback(row.ID); err == nil || len(calls) != 0 {
		t.Fatalf("standalone rollback touched an active cluster: %v (%v)", err, calls)
	}
	row.Interface = "wg-nxaux"
	if err := c.journal.save(row); err != nil {
		t.Fatal(err)
	}
	if result, err := c.rollback(row.ID); err != nil || result.Status != "rolled_back" || !slices.Equal(calls, []string{"a:wg.rollback"}) {
		t.Fatalf("independent interface rollback failed: %#v %v (%v)", result, err, calls)
	}
}

func TestEmptyStandbyPreflightMatchesPythonRevision(t *testing.T) {
	p := testClusterInput(t, "create")
	links := `[{"ifname":"eth0","link_type":"ether","flags":["UP"],"addr_info":[{"family":"inet","local":"192.168.2.12","prefixlen":24}]}]`
	routes := `[{"dev":"eth0","from":"192.168.2.12","dst":"192.168.2.11"}]`
	facts, err := inspectEmptyStandby(p, []byte(links+"\n"+routes+"\n"))
	const pythonRevision = "7f0e5fc192b84b058f78da2da079b9c9784dca65d5321cdccdac08aa4304d958"
	if err != nil || !facts.SupportsWGImport || facts.Revision != pythonRevision {
		t.Fatalf("read-only preflight disagrees with installed helper: %#v (%v)", facts, err)
	}
	facts, err = inspectEmptyStandby(p, []byte(links+"\n"+`[{"dev":"eth0","gateway":"192.168.2.1"}]`))
	if err == nil || facts.SupportsWGImport {
		t.Fatal("routed peer accepted for VRRP")
	}
}

func TestClusterEnrollmentSurvivesRestartAndReportsCurrentOwner(t *testing.T) {
	stateDir := t.TempDir()
	cfg := settings{StateDir: stateDir, Hosts: []host{{ID: "local", Kind: "linux", Transport: "local"}}}
	p := testClusterInput(t, "adopt")
	remote, public, err := createStandbyIdentity(stateDir, p)
	if err != nil {
		t.Fatal(err)
	}
	again, secondPublic, err := createStandbyIdentity(stateDir, p)
	if err != nil || public != secondPublic || again.Key != remote.Key {
		t.Fatalf("failed to reuse created identity safely: %v", err)
	}
	saved := clusterEnrollment{Cluster: p, LocalID: "local", Remote: remote}
	raw, err := json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	if err := writePrivateFile(filepath.Join(stateDir, "cluster.json"), raw); err != nil {
		t.Fatal(err)
	}
	var moved bool
	c := newController(cfg, nil, func(_ context.Context, h host, op string, args map[string]any, dest any) error {
		first, second := testPairFacts()
		if op != "cluster.inspect" || args["vip"] != p.VIP {
			t.Errorf("unexpected RPC %v", op)
		}
		facts := second
		if h.ID == "local" {
			facts = first
		}
		if moved {
			facts.VIPPresent = !facts.VIPPresent
		}
		return mockJSON(dest, facts)
	})
	if err := c.loadCluster(); err != nil {
		t.Fatal(err)
	}
	got := c.clusterStatus(t.Context())
	if !got.Configured || got.Owner != "local" || got.VIP != p.VIP || !got.StandbyReadOnly {
		t.Fatalf("unexpected initial saved-cluster state: %#v", got)
	}
	moved = true
	got = c.clusterStatus(t.Context())
	if got.Status != "ready" || got.Owner != standbyID || !c.standbyReadOnly(standbyID) {
		t.Fatalf("unexpected post-failover saved-cluster state: %#v", got)
	}
	if hosts := c.registeredHosts(); len(hosts) != 2 || hosts[1].ID != standbyID {
		t.Fatalf("bad registered hosts: %#v", hosts)
	}
	proposal := proposal{Kind: "wg.peer", Interface: p.Interface, Hosts: []string{"local", standbyID}}
	if _, err := c.preview(t.Context(), proposal); err == nil {
		t.Fatal("write plan against an adopted read-only standby accepted")
	}
}

func TestClusterRollbackDropsVIPBeforeClonedWireguard(t *testing.T) {
	cfg := settings{Hosts: []host{{ID: "local", Kind: "linux", Transport: "local"}}}
	var calls []string
	c := newController(cfg, nil, func(_ context.Context, h host, op string, args map[string]any, dest any) error {
		calls = append(calls, h.ID+" "+op)
		if op == "cluster.wg.rollback" && args["token"] != "wg-rollback" {
			t.Fatal("incorrect rollback compensation")
		}
		return nil
	})
	remote := host{ID: standbyID, Transport: "ssh"}
	current := clusterEnrollment{Cluster: testClusterInput(t, "create"), LocalID: "local", Remote: remote}
	row := job{Receipts: []receipt{{standbyID, "wg:wg-rollback"}, {standbyID, "standby-rollback"}, {"local", "primary-rollback"}}}
	if !c.rollbackCluster(current, &row) || len(row.Receipts) != 0 {
		t.Fatalf("rollback receipts not cleared: %#v", row.Receipts)
	}
	expect := []string{"local cluster.rollback", "standby cluster.rollback", "standby cluster.wg.rollback"}
	if !slices.Equal(calls, expect) {
		t.Fatalf("unexpected compensation order: %v", calls)
	}
}
