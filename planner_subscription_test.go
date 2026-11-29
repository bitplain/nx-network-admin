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
