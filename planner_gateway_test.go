package main

import (
	"context"
	"slices"
	"testing"
)

func TestManagedGatewayDefaultsToFullTunnel(t *testing.T) {
	states := map[string]gatewaySnapshot{
		"a": {Enabled: true, Interface: "wg-nx1"},
		"b": {Enabled: true, Interface: "wg-nx1"},
	}
	c := testController(t, func(_ context.Context, target host, op string, _ map[string]any, dst any) error {
		if op != "gateway.inventory" {
			t.Fatalf("unexpected operation %q", op)
		}
		return mockJSON(dst, states[target.ID])
	})
	ctx := context.Background()
	targets := []string{"a", "b"}
	routes, err := c.gatewayClientRoutes(ctx, targets, "wg-nx1")
	if err != nil || !slices.Equal(routes, []string{"0.0.0.0/0", "::/0"}) {
		t.Fatalf("expected full tunnel, got %v: %v", routes, err)
	}
	states["b"] = gatewaySnapshot{Interface: "wg-nx1"}
	if _, err := c.gatewayClientRoutes(ctx, targets, "wg-nx1"); err == nil {
		t.Fatal("a degraded pair must not issue a full-tunnel profile")
	}
	if routes, err := c.gatewayClientRoutes(ctx, targets, "wg0"); err != nil || len(routes) != 0 {
		t.Fatalf("existing unmanaged profile defaults changed: %v: %v", routes, err)
	}
}

func TestWireGuardInterfaceRollbackRequiresGatewayRollbackFirst(t *testing.T) {
	c := testController(t, func(_ context.Context, _ host, op string, _ map[string]any, dst any) error {
		if op != "gateway.inventory" {
			t.Fatalf("rollback touched the WireGuard interface: %q", op)
		}
		return mockJSON(dst, gatewaySnapshot{Interface: "wg-nx1", Enabled: true})
	})
	row := job{
		jobView:   jobView{ID: "managed-interface", Kind: "wg.interface", Status: "done", Rollbackable: true},
		Interface: "wg-nx1",
		Receipts:  []receipt{{Host: "a", Token: "fixture"}},
	}
	if err := c.journal.save(row); err != nil {
		t.Fatal(err)
	}
	if _, err := c.rollback(row.ID); err == nil {
		t.Fatal("rollback accepted while the gateway uses the interface")
	}
}
