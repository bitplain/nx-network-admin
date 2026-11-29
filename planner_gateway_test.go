package main

import (
	"context"
	"slices"
	"testing"
)

func TestManagedGatewayDefaultsToFullTunnel(t *testing.T) {
	states := map[string]gatewaySnapshot{
		"a": {Enabled: true, Interface: "wg-nx1", DNSAddress: "10.67.0.1"},
		"b": {Enabled: true, Interface: "wg-nx1", DNSAddress: "10.67.0.1"},
	}
	first := states["a"]
	first.Bootstrap.Endpoint = "vpn.example.test:51820"
	states["a"] = first
	c := testController(t, func(_ context.Context, target host, op string, _ map[string]any, dst any) error {
		if op != "gateway.inventory" {
			t.Fatalf("unexpected operation %q", op)
		}
		return mockJSON(dst, states[target.ID])
	})
	ctx := context.Background()
	targets := []string{"a", "b"}
	defaults, err := c.gatewayProfileDefaults(ctx, targets, "wg-nx1")
	if err != nil || !slices.Equal(defaults.Routes, []string{"0.0.0.0/0", "::/0"}) ||
		!slices.Equal(defaults.DNS, []string{"10.67.0.1"}) || defaults.Endpoint != "" {
		t.Fatalf("expected full tunnel, got %v: %v", defaults.Routes, err)
	}
	if single, err := c.gatewayProfileDefaults(ctx, []string{"a"}, "wg-nx1"); err != nil || single.Endpoint != first.Bootstrap.Endpoint {
		t.Fatalf("expected standalone endpoint, got %q: %v", single.Endpoint, err)
	}
	states["b"] = gatewaySnapshot{Interface: "wg-nx1"}
	if _, err := c.gatewayProfileDefaults(ctx, targets, "wg-nx1"); err == nil {
		t.Fatal("a degraded pair must not issue a full-tunnel profile")
	}
	if defaults, err := c.gatewayProfileDefaults(ctx, targets, "wg0"); err != nil || len(defaults.Routes) != 0 {
		t.Fatalf("existing unmanaged profile defaults changed: %v: %v", defaults.Routes, err)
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
