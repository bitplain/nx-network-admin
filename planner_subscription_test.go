package main

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestHAUpdatesSubscriptionsStandbyFirstAndRollsBothBack(t *testing.T) {
	before := strings.Repeat("1", 64)
	after := strings.Repeat("2", 64)
	other := strings.Repeat("3", 64)
	for _, test := range []struct {
		name, previewB, applyA, result string
		events                         []string
	}{
		{"healthy", before, after, "done", []string{"b:apply", "a:apply"}},
		{"different current state", other, after, "preview rejected", nil},
		{"different payload", before, other, "rolled_back", []string{"b:apply", "a:apply", "a:rollback", "b:rollback"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var events []string
			c := testController(t, func(_ context.Context, node host, op string, args map[string]any, dest any) error {
				switch op {
				case "wg.inventory":
					return mockJSON(dest, clusterSnapshot(node))
				case "mihomo.subscription.preview":
					state := before
					if node.ID == "b" {
						state = test.previewB
					}
					return mockJSON(dest, map[string]any{
						"revision": "pre-" + node.ID, "state_fingerprint": state,
						"summary": map[string]any{"action": "upsert", "route": "vpn", "subscription_count": 1},
					})
				case "mihomo.subscription.apply":
					events = append(events, node.ID+":apply")
					state := after
					if node.ID == "a" {
						state = test.applyA
					}
					if args["revision"] != "pre-"+node.ID {
						t.Fatalf("wrong revision for %s", node.ID)
					}
					return mockJSON(dest, map[string]string{"token": "token-" + node.ID, "state_fingerprint": state})
				case "mihomo.rollback":
					events = append(events, node.ID+":rollback")
					if args["token"] != "token-"+node.ID {
						t.Fatalf("wrong rollback token for %s", node.ID)
					}
					return nil
				default:
					t.Fatalf("unexpected call %s", op)
					return nil
				}
			})
			p, err := c.preview(t.Context(), proposal{
				Kind: "mihomo.subscription", Hosts: []string{"a", "b"}, Name: "lab-vpn",
				Action: "upsert", URL: "https://sub.example.test/payload?token=fixture", Route: "vpn",
			})
			if test.result == "preview rejected" {
				if err == nil || len(events) != 0 {
					t.Fatalf("divergent pair unexpectedly accepted: %v %v", err, events)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			public, err := json.Marshal(p)
			if err != nil || strings.Contains(string(public), "state_fingerprint") || strings.Contains(string(public), "token=fixture") {
				t.Fatalf("private state escaped the plan: %v", err)
			}
			result, err := c.apply(p.ID)
			if err != nil || result.Status != test.result || !slices.Equal(events, test.events) {
				t.Fatalf("unexpected transaction result: %s %v %v", result.Status, err, events)
			}
		})
	}
}

func TestHAFallbackForDedicatedSubscriptionGroup(t *testing.T) {
	var order []string
	c := testController(t, func(_ context.Context, node host, op string, args map[string]any, dest any) error {
		if op == "wg.inventory" {
			return mockJSON(dest, clusterSnapshot(node))
		}
		if args["action"] != "fallback" || args["group"] != "NX-VPN" ||
			args["name"] != nil || args["url"] != nil || args["exit"] != nil || args["route"] != nil {
			t.Fatalf("unexpected fallback payload for %s: %v", op, args)
		}
		switch op {
		case "mihomo.subscription.preview":
			return mockJSON(dest, map[string]any{
				"revision": "pre-" + node.ID, "state_fingerprint": strings.Repeat("1", 64),
				"summary": map[string]any{
					"action": "fallback", "route": "vpn", "group": "NX-VPN", "exit_label": "PROXY",
					"subscription_count": 1, "unexpected_private_url": "https://private.example.test",
				},
			})
		case "mihomo.subscription.apply":
			if args["revision"] != "pre-"+node.ID {
				t.Fatalf("wrong revision for %s", node.ID)
			}
			order = append(order, node.ID)
			return mockJSON(dest, map[string]string{"token": "token-" + node.ID, "state_fingerprint": strings.Repeat("2", 64)})
		default:
			t.Fatalf("unexpected call %s", op)
			return nil
		}
	})
	p, err := c.preview(t.Context(), proposal{Kind: "mihomo.subscription", Hosts: []string{"a", "b"}, Action: "fallback", Group: "NX-VPN"})
	if err != nil {
		t.Fatal(err)
	}
	public, err := json.Marshal(p)
	if err != nil || strings.Contains(string(public), "private.example.test") || strings.Contains(string(public), "state_fingerprint") ||
		!strings.Contains(string(public), `"exit_label":"PROXY"`) {
		t.Fatalf("bad fallback preview: %v %s", err, public)
	}
	result, err := c.apply(p.ID)
	if err != nil || result.Status != "done" || !slices.Equal(order, []string{"b", "a"}) {
		t.Fatalf("fallback did not apply standby first: %v %s %v", err, result.Status, order)
	}
}

func TestSubscriptionFallbackRejectsUnsafeArguments(t *testing.T) {
	c := testController(t, func(_ context.Context, _ host, _ string, _ map[string]any, _ any) error {
		t.Fatal("invalid fallback reached a host")
		return nil
	})
	for _, p := range []proposal{
		{},
		{Group: "PROXY"},
		{Group: "NX-VPN", Exit: 1},
		{Group: "NX-VPN", Name: "fixture"},
		{Group: "NX-VPN", URL: "https://example.test"},
		{Group: "NX-VPN", Route: "direct"},
	} {
		p.Kind, p.Action, p.Hosts = "mihomo.subscription", "fallback", []string{"a"}
		if _, err := c.preview(t.Context(), p); err == nil {
			t.Fatalf("invalid fallback accepted: %+v", p)
		}
	}
}

func TestAutomaticVPNExitPreviewExposesPriorityWithoutSubscriptionURL(t *testing.T) {
	var calls []string
	c := testController(t, func(_ context.Context, node host, op string, args map[string]any, dest any) error {
		if op == "wg.inventory" {
			return mockJSON(dest, clusterSnapshot(node))
		}
		if op != "mihomo.subscription.preview" || args["automatic"] != true || args["action"] != "upsert" {
			t.Fatalf("unexpected request: %s %#v", op, args)
		}
		calls = append(calls, node.ID)
		return mockJSON(dest, map[string]any{
			"revision": "rev-" + node.ID, "state_fingerprint": strings.Repeat("a", 64),
			"summary": map[string]any{
				"route": "vpn", "group": "NX-VPN", "automatic": true, "subscription_count": 2,
				"failover_order": []string{"primary", "backup"}, "url": args["url"],
			},
		})
	})
	plan, err := c.preview(t.Context(), proposal{
		Kind: "mihomo.subscription", Hosts: []string{"a", "b"}, Name: "backup",
		Action: "upsert", Route: "vpn", Automatic: true, URL: "https://example.test/?key=fixture-secret",
	})
	if err != nil || !slices.Equal(calls, []string{"b", "a"}) {
		t.Fatalf("unexpected preview: %v, %v", err, calls)
	}
	raw, err := json.Marshal(plan)
	if err != nil || !strings.Contains(string(raw), `"failover_order":["primary","backup"]`) || strings.Contains(string(raw), "fixture-secret") {
		t.Fatalf("public preview missing priority or leaked URL: %v %s", err, raw)
	}
}
