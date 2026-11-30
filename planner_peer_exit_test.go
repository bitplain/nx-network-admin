package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestPeerExitUsesSharedRuleFingerprintAndRollsBackStandby(t *testing.T) {
	exit := "amz-tuic"
	for _, different := range []bool{false, true} {
		name := "rollback"
		if different {
			name = "divergent rules"
		}
		t.Run(name, func(t *testing.T) {
			var order []string
			c := testController(t, func(_ context.Context, node host, op string, args map[string]any, dest any) error {
				switch op {
				case "wg.inventory":
					return mockJSON(dest, clusterSnapshot(node))
				case "mihomo.peer_exit.preview":
					hash := strings.Repeat("a", 64)
					if different && node.ID == "a" {
						hash = strings.Repeat("b", 64)
					}
					return mockJSON(dest, map[string]any{"revision": "rev-" + node.ID, "state_fingerprint": hash,
						"summary": peerExitSummary{Interface: "wg0", Addresses: []string{"10.8.0.14/32"}, After: exit, AffectedRules: 2}})
				case "mihomo.peer_exit.apply":
					order = append(order, node.ID+":apply")
					if args["exit"] != exit || args["revision"] != "rev-"+node.ID {
						t.Fatalf("bad peer exit arguments: %v", args)
					}
					if node.ID == "a" {
						return errors.New("master rejected test")
					}
					return mockJSON(dest, map[string]string{"token": "standby-receipt"})
				case "mihomo.rollback":
					order = append(order, node.ID+":rollback")
					return nil
				default:
					t.Fatalf("unexpected RPC %s", op)
					return nil
				}
			})
			plan, err := c.preview(t.Context(), proposal{Kind: "mihomo.peer_exit", Interface: "wg0",
				Hosts: []string{"a", "b"}, PublicKey: clusterSnapshot(host{ID: "a"}).Interfaces[0].PublicKey, PeerExit: &exit})
			if different {
				if err == nil || len(order) != 0 {
					t.Fatalf("divergent shared rules accepted: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			job, err := c.apply(plan.ID)
			if err != nil || job.Status != "rolled_back" || !slices.Equal(order, []string{"b:apply", "a:apply", "b:rollback"}) {
				t.Fatalf("unexpected paired result: %s %v %v", job.Status, err, order)
			}
		})
	}
}
