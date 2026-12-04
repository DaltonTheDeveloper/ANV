package guard

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestOnlineCapabilityFailureShapePreservesStrictOracle(t *testing.T) {
	capability, policy := []byte("fixed public capability\n"), []byte("fixed public policy\n")
	for _, mode := range []string{"positive", "exit", "files", "stdout", "stderr", "tool-marker"} {
		t.Run(mode, func(t *testing.T) {
			result := OnlineWorkResult{Transaction: strings.Repeat("a", 32), Files: map[string][]byte{"capability.txt": capability, "online-policy.json": policy}, Stdout: []byte("ANV_ONLINE_CAPABILITY_PASS\n")}
			detail := ""
			switch mode {
			case "exit":
				result.ExitCode = 77
				detail = "capability-exit"
			case "files":
				result.Files["capability.txt"] = []byte("synthetic-private-file-value")
				detail = "capability-files"
			case "stdout":
				result.Stdout = []byte("synthetic-private-stdout-value")
				detail = "capability-stdout"
			case "stderr":
				result.Stderr = []byte("synthetic-private-stderr-value")
				detail = "capability-stderr"
			case "tool-marker":
				result.ExitCode = 77
				result.Stdout = nil
				result.Stderr = []byte("ANV_CODEX_TOOL_CAPABILITY_FAILED\n")
				detail = "capability-exit"
			}
			err := onlineCapabilityOutcome(result, capability, policy)
			if mode == "positive" {
				if err != nil {
					t.Fatal("unchanged exact capability positive refused")
				}
				return
			}
			var refusal *OnlineRefusal
			if !errors.Is(err, Err) || !errors.As(err, &refusal) || refusal.Detail != detail || refusal.Capability == nil {
				t.Fatal("closed capability refusal missing", err)
			}
			if strings.Contains(err.Error(), "synthetic-private") || strings.Contains(err.Error(), "fixed public") {
				t.Fatal("raw capability bytes exposed")
			}
			if mode == "tool-marker" && (!refusal.Capability.ToolFailureMarker || refusal.Capability.BootstrapExit != 77) {
				t.Fatal("fixed tool marker/exit not distinguished")
			}
		})
	}
	err := &OnlineRefusal{Capability: &OnlineCapabilityFacts{BootstrapExit: 255}}
	if !strings.Contains(err.Error(), "capability-shape=unavailable") {
		t.Fatal("unbounded bootstrap diagnostic rendered")
	}
}

func TestOnlineFailureHintsAreClosedAndDoNotAdmitSchema(t *testing.T) {
	policy := onlineTestPolicy()
	table, bridge := "anv_online_"+strings.Repeat("a", 32), "anvo"+strings.Repeat("a", 11)
	objects := onlineNftObjects(table, bridge, policy, false, true)
	for _, object := range objects {
		if rule, ok := object["rule"].(nftObject); ok {
			expr := rule["expr"].([]any)
			rule["expr"] = append([]any{nftMatch(nftMeta("nfproto"), "ipv4")}, expr...)
			break
		}
	}
	raw, _ := json.Marshal(nftObject{"nftables": objects})
	if validateOnlineNft(raw, table, bridge, policy, false, true) == nil {
		t.Fatal("diagnostic normalization broadened admission")
	}
	facts := onlineFirewallShape(raw, table, bridge, policy, false, true)
	if facts == nil || facts.Rules != 4 || facts.ExpectedRules != 4 || facts.Expressions != 15 || facts.ExpectedExpressions != 14 || facts.NFProtoIPv4Matches != 1 || facts.CTScalarStates != 2 {
		t.Fatal("bounded shape mismatch", facts)
	}
	err := &OnlineRefusal{Phase: "netns-firewall", Detail: "guest-firewall-schema", Firewall: facts}
	message := err.Error()
	if !strings.Contains(message, "expressions:15/14") || !strings.Contains(message, "nfproto-ipv4:1") || strings.Contains(message, "1.1.1.1") || strings.Contains(message, "example.org") || strings.Contains(message, table) {
		t.Fatal("facts omitted or raw rule value exposed", message)
	}
	err.Detail = "synthetic-private-source-secret"
	facts.Expressions = 5000
	if strings.Contains(err.Error(), "synthetic-private") || !strings.Contains(err.Error(), "detail=unavailable") || !strings.Contains(err.Error(), "firewall-shape=unavailable") {
		t.Fatal("unbounded hint rendered")
	}
	if onlineFirewallShape([]byte(`{"nftables":[],"nftables":[]}`), table, bridge, policy, false, true) != nil {
		t.Fatal("ambiguous diagnostic JSON accepted")
	}
	s := &onlineSession{phase: "agent-exec"}
	s.beginCleanup(Err)
	s.refused("host-firewall-command")
	if s.failureDetail != "" {
		t.Fatal("cleanup hint replaced an earlier actor failure")
	}
	for _, first := range [][]byte{raw, []byte("unavailable")} {
		s = &onlineSession{phase: "host-firewall", table: table, bridge: bridge, policy: policy}
		s.noteFirewallFailure("host-firewall-schema", first, false, true)
		original := s.firewallFacts
		s.beginCleanup(Err)
		s.noteFirewallFailure("host-firewall-schema", raw, false, true)
		if s.firewallFacts != original {
			t.Fatal("same-detail cleanup replaced first facts/nil")
		}
	}
}
