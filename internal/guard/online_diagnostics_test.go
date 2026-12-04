package guard

import (
	"encoding/json"
	"strings"
	"testing"
)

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
