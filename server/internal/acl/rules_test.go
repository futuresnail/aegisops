package acl

import (
	"testing"

	"ops-monitor/server/internal/model"
)

func TestNormalizeRules_IndependentTCPUDP_NoCartesianProduct(t *testing.T) {
	in := []PortRule{
		{Protocol: "tcp", Spec: "22,2222,22,8000-8010,8011-8020"},
		{Protocol: "udp", Spec: "51820"},
	}
	out, err := NormalizeRules(in)
	if err != nil {
		t.Fatalf("NormalizeRules failed: %v", err)
	}
	if len(out) != 2 {
		t.Fatalf("expected 2 independent rules, got %d", len(out))
	}
	if out[0].Protocol != "tcp" || out[0].Spec != "22,2222,8000-8020" {
		t.Fatalf("unexpected rule 0: %+v", out[0])
	}
	if out[1].Protocol != "udp" || out[1].Spec != "51820" {
		t.Fatalf("unexpected rule 1: %+v", out[1])
	}
}

func TestNormalizeRules_RejectsInvalidSpecs(t *testing.T) {
	badCases := [][]PortRule{
		{{Protocol: "icmp", Spec: "22"}},
		{{Protocol: "tcp", Spec: "0"}},
		{{Protocol: "tcp", Spec: "65536"}},
		{{Protocol: "udp", Spec: "9000-8000"}},
		{{Protocol: "tcp", Spec: ""}},
		{{Protocol: "tcp", Spec: "22,,443"}},
	}
	for i, tc := range badCases {
		if _, err := NormalizeRules(tc); err == nil {
			t.Fatalf("case %d: expected error for invalid rule %+v", i, tc)
		}
	}
}

func TestValidateGrantAgainstPolicy_BoundariesAndNoExpansion(t *testing.T) {
	pol := &model.AccessPolicy{
		UserID:    2,
		NodeIDs:   "1,2",
		Services:  "ssh,git",
		Protocols: "tcp",
		PortsSpec: "22,2222,8000-8100",
		MaxHours:  8,
		Enabled:   true,
	}

	// Valid within policy
	rulesOK, _ := NormalizeRules([]PortRule{{Protocol: "tcp", Spec: "22,8050-8060"}})
	if err := ValidateGrantAgainstPolicy(pol, "1", "ssh", rulesOK, 4); err != nil {
		t.Fatalf("expected valid grant within policy, got: %v", err)
	}

	// Empty services + empty rules MUST be rejected (no scope expansion!)
	if err := ValidateGrantAgainstPolicy(pol, "1", "", nil, 4); err == nil {
		t.Fatalf("expected error on empty services and empty rules")
	}

	// Exceeds max hours
	if err := ValidateGrantAgainstPolicy(pol, "1", "ssh", nil, 12); err == nil {
		t.Fatalf("expected error when hours > MaxHours")
	}

	// Unauthorized node (node 3 or *)
	if err := ValidateGrantAgainstPolicy(pol, "*", "ssh", nil, 4); err == nil {
		t.Fatalf("expected error when requesting * nodes outside policy 1,2")
	}
	if err := ValidateGrantAgainstPolicy(pol, "3", "ssh", nil, 4); err == nil {
		t.Fatalf("expected error when requesting unauthorized node 3")
	}

	// Unauthorized protocol (UDP when policy only allows TCP)
	udpRule, _ := NormalizeRules([]PortRule{{Protocol: "udp", Spec: "8050"}})
	if err := ValidateGrantAgainstPolicy(pol, "1", "", udpRule, 4); err == nil {
		t.Fatalf("expected error when requesting UDP outside TCP-only policy")
	}

	// Unauthorized port (9000 outside 22,2222,8000-8100)
	outPort, _ := NormalizeRules([]PortRule{{Protocol: "tcp", Spec: "9000"}})
	if err := ValidateGrantAgainstPolicy(pol, "1", "", outPort, 4); err == nil {
		t.Fatalf("expected error when requesting port outside policy PortsSpec")
	}
}
