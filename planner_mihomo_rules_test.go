package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestHAMihomoRuleChangesStandbyFirstWithRollback(t *testing.T) {
	for _, kind := range []string{"mihomo.domain", "mihomo.provider"} {
		t.Run(kind, func(t *testing.T) {
			request := proposal{Kind: kind, Hosts: []string{"a", "b"}, Provider: "fixture",
				Domain: "Example.test.", DomainType: "DOMAIN-SUFFIX"}
			create := kind == "mihomo.provider"
			if create {
				request.Group, request.FakeIP = "NX-VPN", true
			}
			var events []string
			c := testController(t, func(_ context.Context, node host, op string, args map[string]any, dest any) error {
				switch op {
				case "wg.inventory":
					return mockJSON(dest, clusterSnapshot(node))
				case kind + ".preview", kind + ".apply":
					if args["provider"] != "fixture" || args["domain"] != "example.test" || args["domain_type"] != "DOMAIN-SUFFIX" ||
						(create && (args["group"] != "NX-VPN" || args["fake_ip"] != true)) ||
						(!create && (args["group"] != nil || args["fake_ip"] != nil || args["rules"] != nil)) {
						t.Fatalf("unexpected payload for %s: %v", op, args)
					}
					if op == kind+".apply" {
						if args["revision"] != "pre-"+node.ID {
							t.Fatalf("missing revision for %s", node.ID)
						}
						events = append(events, "apply:"+node.ID)
						return mockJSON(dest, map[string]string{"token": "token-" + node.ID})
					}
					summary := map[string]any{
						"provider": "fixture", "group": "NX-VPN", "rule": "DOMAIN-SUFFIX,example.test",
						"unexpected_private_location": "/fixture/private",
					}
					if create {
						summary["position"], summary["fake_ip"] = 4, true
					} else {
						summary["added"] = []string{"DOMAIN-SUFFIX,example.test"}
					}
					return mockJSON(dest, map[string]any{"revision": "pre-" + node.ID, "summary": summary})
				case "mihomo.rollback":
					if args["token"] != "token-"+node.ID {
						t.Fatalf("unexpected rollback token for %s", node.ID)
					}
					events = append(events, "rollback:"+node.ID)
					return nil
				default:
					t.Fatalf("unexpected RPC: %s", op)
					return nil
				}
			})
			plan, err := c.preview(t.Context(), request)
			if err != nil {
				t.Fatal(err)
			}
			public, err := json.Marshal(plan)
			if err != nil || strings.Contains(string(public), "/fixture/private") {
				t.Fatalf("unapproved data in preview: %s %v", public, err)
			}
			result, err := c.apply(plan.ID)
			if err != nil || result.Status != "done" || !result.Rollbackable {
				t.Fatalf("apply=%+v %v", result, err)
			}
			row, err := c.rollback(plan.ID)
			if err != nil || row.Status != "rolled_back" || !slices.Equal(events, []string{"apply:b", "apply:a", "rollback:a", "rollback:b"}) {
				t.Fatalf("rollback=%+v %v, events=%v", row, err, events)
			}
		})
	}
}

func TestMihomoRuleChangesRejectInvalidInputBeforePreview(t *testing.T) {
	c := testController(t, func(_ context.Context, _ host, op string, _ map[string]any, _ any) error {
		t.Fatalf("invalid input reached an RPC: %s", op)
		return nil
	})
	for _, request := range []proposal{
		{Kind: "mihomo.domain", Provider: "fixture", Domain: "https://example.test/a", DomainType: "DOMAIN"},
		{Kind: "mihomo.domain", Provider: "fixture", Domain: "127.0.0.1", DomainType: "DOMAIN"},
		{Kind: "mihomo.domain", Provider: "fixture", Domain: "example..test", DomainType: "DOMAIN"},
		{Kind: "mihomo.domain", Provider: "fixture", Domain: "example.test", DomainType: "MATCH"},
		{Kind: "mihomo.domain", Provider: "fixture", Domain: "example.test", DomainType: "DOMAIN", Group: "DIRECT"},
		{Kind: "mihomo.domain", Provider: "fixture", Domain: "example.test", DomainType: "DOMAIN", FakeIP: true},
		{Kind: "mihomo.provider", Provider: "fixture", Group: "UNAPPROVED"},
		{Kind: "mihomo.provider", Provider: "../fixture", Group: "NX-VPN"},
		{Kind: "mihomo.provider", Provider: "fixture", Group: "NX-VPN", DomainType: "DOMAIN"},
		{Kind: "mihomo.provider", Provider: "fixture", Group: "NX-VPN", Domain: "example.test"},
	} {
		request.Hosts = []string{"a"}
		if _, err := c.preview(t.Context(), request); err == nil {
			t.Fatalf("invalid request accepted: %+v", request)
		}
	}
}

func TestMihomoDomainRejectsDifferentGroupsInPair(t *testing.T) {
	c := testController(t, func(_ context.Context, node host, op string, _ map[string]any, dest any) error {
		if op == "wg.inventory" {
			return mockJSON(dest, clusterSnapshot(node))
		}
		if op != "mihomo.domain.preview" {
			return errors.New("unexpected mutation")
		}
		group := "NX-VPN"
		if node.ID == "b" {
			group = "DIRECT"
		}
		return mockJSON(dest, map[string]any{"revision": "rev", "summary": map[string]any{
			"provider": "fixture", "group": group, "rule": "DOMAIN,example.test",
		}})
	})
	_, err := c.preview(t.Context(), proposal{Kind: "mihomo.domain", Hosts: []string{"a", "b"}, Provider: "fixture",
		Domain: "example.test", DomainType: "DOMAIN"})
	if err == nil || !strings.Contains(err.Error(), "разные группы") {
		t.Fatalf("unexpected result for mismatched host mappings: %v", err)
	}
}

func TestMihomoRuleChangesRequireMatchingReceipts(t *testing.T) {
	for _, scenario := range []struct {
		name, kind, status, token string
		added, rollback           bool
	}{
		{"missing creation receipt", "mihomo.provider", "unknown", "", false, false},
		{"missing append receipt", "mihomo.domain", "unknown", "", true, false},
		{"unexpected change to existing domain", "mihomo.domain", "rolled_back", "fixture", false, true},
		{"existing domain is a no-op", "mihomo.domain", "done", "", false, false},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			request := proposal{Kind: scenario.kind, Hosts: []string{"a"}, Provider: "fixture",
				Domain: "example.test", DomainType: "DOMAIN"}
			summary := map[string]any{"provider": "fixture", "group": "NX-VPN", "rule": "DOMAIN,example.test"}
			if scenario.kind == "mihomo.provider" {
				request.Group = "NX-VPN"
				summary["position"], summary["fake_ip"] = 1, false
			}
			if scenario.added {
				summary["added"] = []string{"DOMAIN,example.test"}
			}
			rolled := false
			c := testController(t, func(_ context.Context, _ host, op string, _ map[string]any, dest any) error {
				switch op {
				case scenario.kind + ".preview":
					return mockJSON(dest, map[string]any{"revision": "rev", "summary": summary})
				case scenario.kind + ".apply":
					return mockJSON(dest, map[string]any{"token": scenario.token})
				case "mihomo.rollback":
					rolled = true
					return nil
				default:
					t.Fatalf("unexpected RPC: %s", op)
					return nil
				}
			})
			draft, err := c.preview(t.Context(), request)
			if err != nil {
				t.Fatal(err)
			}
			result, err := c.apply(draft.ID)
			if err != nil || result.Status != scenario.status || rolled != scenario.rollback {
				t.Fatalf("unexpected result: %+v %v rolled=%v", result, err, rolled)
			}
		})
	}
}
