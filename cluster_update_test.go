package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func replicaUpdateFixture(t *testing.T, rpc rpcFunc) *controller {
	t.Helper()
	dir := t.TempDir()
	input := testClusterInput(t, "create")
	input.AdminVIP = true
	peer, _, err := createStandbyIdentity(dir, input)
	if err != nil {
		t.Fatal(err)
	}
	local := host{ID: "primary", Kind: "linux", Transport: "local"}
	state, err := json.Marshal(clusterEnrollment{Cluster: input, LocalID: local.ID, Remote: peer})
	if err != nil {
		t.Fatal(err)
	}
	if err := writePrivateFile(filepath.Join(dir, "cluster.json"), state); err != nil {
		t.Fatal(err)
	}
	cfg := settings{Listen: input.PrimaryAddress + ":9443", StateDir: dir, Hosts: []host{local}}
	c := newController(cfg, nil, rpc)
	if err := c.loadCluster(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestReplicaUpdateTargetsOnlyEnrolledStandby(t *testing.T) {
	archive := []byte{0x1f, 0x8b, 'f', 'x'}
	calls := 0
	c := replicaUpdateFixture(t, func(_ context.Context, target host, op string, args map[string]any, dest any) error {
		calls++
		if target.ID != standbyID || target.Transport != "ssh" || target.Port != 2222 || target.User != "nx-network-rpc" ||
			target.Address != "192.168.2.12" || op != "cluster.update.install" || args["version"] != "v0.1.8" ||
			!bytes.Equal(args["archive"].([]byte), archive) {
			t.Fatal("unexpected replica update relay request")
		}
		return mockJSON(dest, map[string]string{"version": "0.1.8"})
	})
	if err := c.relayReplicaUpdate(t.Context(), "v0.1.8", bytes.NewReader(archive)); err != nil || calls != 1 {
		t.Fatalf("replica update failed with %d calls (%v)", calls, err)
	}
}

func TestReplicaUpdateRejectsMissingOrChangedEnrollment(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		change func(*testing.T, *controller)
	}{
		{name: "manual pair", change: func(_ *testing.T, c *controller) { c.enrolled.Store(nil) }},
		{name: "no admin VIP", change: func(_ *testing.T, c *controller) { c.enrolled.Load().Cluster.AdminVIP = false }},
		{name: "wrong local address", change: func(_ *testing.T, c *controller) { c.cfg.Listen = "192.168.2.12:9443" }},
		{name: "changed SSH pin", change: func(t *testing.T, c *controller) {
			if err := writePrivateFile(c.enrolled.Load().Remote.KnownHosts, []byte("wrong pin\n")); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			c := replicaUpdateFixture(t, func(context.Context, host, string, map[string]any, any) error {
				t.Fatal("changed enrollment reached remote update RPC")
				return nil
			})
			scenario.change(t, c)
			if err := c.relayReplicaUpdate(t.Context(), "v0.1.8", bytes.NewReader([]byte{0x1f, 0x8b})); err == nil {
				t.Fatal("changed enrollment accepted")
			}
		})
	}
}

func TestReplicaUpdateCapsInputAndRequiresStableTag(t *testing.T) {
	c := replicaUpdateFixture(t, func(context.Context, host, string, map[string]any, any) error {
		t.Fatal("invalid update reached remote RPC")
		return nil
	})
	archive := make([]byte, replicaUpdateArchiveLimit+1)
	copy(archive, []byte{0x1f, 0x8b})
	if err := c.relayReplicaUpdate(t.Context(), "v0.1.8", bytes.NewReader(archive)); err == nil {
		t.Fatal("oversized archive accepted")
	}
	for _, tag := range []string{"0.1.8", "v00.1.8", "v0.1.8-rc.1", "latest", "v0.1.8\n"} {
		if err := c.relayReplicaUpdate(t.Context(), tag, bytes.NewReader(archive[:2])); err == nil {
			t.Fatalf("unexpected tag accepted %q", tag)
		}
	}
	if err := c.relayReplicaUpdate(t.Context(), "v0.1.8", strings.NewReader("plain text")); err == nil {
		t.Fatal("plain text accepted as a package")
	}
}

func TestReplicaUpdateRequiresExactAcknowledgment(t *testing.T) {
	for _, version := range []string{"", "0.1.7", "v0.1.8"} {
		c := replicaUpdateFixture(t, func(_ context.Context, _ host, _ string, _ map[string]any, dest any) error {
			return mockJSON(dest, map[string]string{"version": version})
		})
		if err := c.relayReplicaUpdate(t.Context(), "v0.1.8", bytes.NewReader([]byte{0x1f, 0x8b})); err == nil {
			t.Fatalf("unconfirmed version accepted %q", version)
		}
	}
}
