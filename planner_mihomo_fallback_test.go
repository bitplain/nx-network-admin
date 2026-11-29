package main

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestFallbackChangesStandbyFirstAndRollsBackOnMasterFailure(t *testing.T) {
	before := []string{"newnid", "defra", "other"}
	after := []string{"newnid", "defra", "amz", "other"}
	var events []string
	c := testController(t, func(_ context.Context, host host, op string, args map[string]any, dest any) error {
		switch op {
		case "wg.inventory":
			return mockJSON(dest, clusterSnapshot(host))
		case "mihomo.fallback.preview":
			if args["group"] != "PROXY" || !slices.Equal(args["members"].([]string), after) {
				t.Fatal("wrong fallback request")
			}
			return mockJSON(dest, map[string]any{
				"revision": "revision-" + host.ID,
				"summary":  mihomoFallbackSummary{Group: "PROXY", Before: before, After: after},
			})
		case "mihomo.fallback.apply":
			events = append(events, host.ID+":apply")
			if args["revision"] != "revision-"+host.ID {
				t.Fatal("wrong revision")
			}
			if host.ID == "a" {
				return errors.New("test master failure")
			}
			return mockJSON(dest, map[string]string{"token": "standby-receipt"})
		case "mihomo.rollback":
			events = append(events, host.ID+":rollback")
			if args["token"] != "standby-receipt" {
				t.Fatal("wrong rollback token")
			}
			return nil
		default:
			t.Fatalf("unexpected operation %s", op)
			return nil
		}
	})
	plan, err := c.preview(t.Context(), proposal{Kind: "mihomo.fallback", Hosts: []string{"a", "b"}, Group: "PROXY", Members: after})
	if err != nil {
		t.Fatal(err)
	}
	job, err := c.apply(plan.ID)
	if err != nil || job.Status != "rolled_back" || !slices.Equal(events, []string{"b:apply", "a:apply", "b:rollback"}) {
		t.Fatalf("unexpected result: %s %v %v", job.Status, err, events)
	}
}
