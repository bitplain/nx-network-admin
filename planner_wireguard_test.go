package main

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
)

const revokeKey = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ="

func TestRevokeNodeLocalPeerChecksBothNodesAndRevertsOnlyTarget(t *testing.T) {
	var operations []string
	c := testController(t, func(_ context.Context, h host, op string, args map[string]any, dest any) error {
		switch op {
		case "wg.inventory":
			return mockJSON(dest, clusterSnapshot(h))
		case "wg.revoke.preview":
			if args["public_key"] != revokeKey || args["interface"] != "wg0" {
				t.Fatalf("unexpected target for %s", h.ID)
			}
			present := h.ID == "a"
			summary := wgRevokeSummary{Interface: "wg0", PublicKey: revokeKey, Present: &present}
			if present {
				summary.Allowed = []string{"10.70.40.8/32"}
			}
			raw, _ := json.Marshal(summary)
			return mockJSON(dest, hostPreview{Revision: "before-" + h.ID, Summary: raw})
		case "wg.revoke.apply":
			operations = append(operations, "apply-"+h.ID)
			if args["revision"] != "before-"+h.ID {
				t.Fatalf("unexpected revision for %s", h.ID)
			}
			if h.ID == "a" {
				return mockJSON(dest, map[string]string{"token": "saved-peer"})
			}
			return mockJSON(dest, map[string]string{})
		case "wg.rollback":
			operations = append(operations, "rollback-"+h.ID)
			if h.ID != "a" || args["token"] != "saved-peer" {
				t.Fatal("rollback unexpectedly reached another peer")
			}
			return nil
		}
		t.Fatalf("unexpected RPC %s", op)
		return nil
	})
	p := proposal{Kind: "wg.revoke", Hosts: []string{"a", "b"}, Interface: "wg0", PublicKey: revokeKey}
	preview, err := c.preview(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	row, err := c.apply(preview.ID)
	if err != nil || row.Status != "done" || row.Profile != nil || !row.Rollbackable {
		t.Fatalf("unexpected revoke result: %v %s", err, row.Status)
	}
	if _, err = c.rollback(preview.ID); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(operations, []string{"apply-b", "apply-a", "rollback-a"}) {
		t.Fatalf("unexpected mutation order: %v", operations)
	}
	p.Hosts = []string{"a"}
	if _, err = c.preview(context.Background(), p); err == nil {
		t.Fatal("standalone revoke was allowed on the HA interface")
	}
}

func TestRevokeRefusesDifferentSharedPeerAddresses(t *testing.T) {
	c := testController(t, func(_ context.Context, h host, op string, _ map[string]any, dest any) error {
		if op == "wg.inventory" {
			return mockJSON(dest, clusterSnapshot(h))
		}
		if op != "wg.revoke.preview" {
			t.Fatalf("revoke should have stopped at preview, got %s", op)
		}
		ip := "10.70.40.8/32"
		if h.ID == "b" {
			ip = "10.70.40.9/32"
		}
		present := true
		summary := wgRevokeSummary{Interface: "wg0", PublicKey: revokeKey, Present: &present, Allowed: []string{ip}}
		raw, _ := json.Marshal(summary)
		return mockJSON(dest, hostPreview{Revision: "before-" + h.ID, Summary: raw})
	})
	p := proposal{Kind: "wg.revoke", Hosts: []string{"a", "b"}, Interface: "wg0", PublicKey: revokeKey}
	if _, err := c.preview(context.Background(), p); err == nil {
		t.Fatal("revoke was allowed for divergent peer addresses")
	}
}
