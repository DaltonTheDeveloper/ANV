package guard

import (
	"bytes"
	"encoding/json"
	"fmt"
)

func closedOnlineDetail(s string) string {
	switch s {
	case "install-already-active", "install-native-custody", "install-network", "install-netns-open", "install-netns-identity", "auth-root-open", "auth-directory-open", "auth-directory-stamp", "auth-directory-filesystem", "auth-current-handle", "auth-current-stamp", "auth-current-name", "auth-mountinfo-read", "auth-mountinfo-policy", "guest-firewall-command", "host-firewall-command", "guest-firewall-schema", "host-firewall-schema", "fence-not-active", "fence-native-custody", "fence-network", "fence-context", "capability-exit", "capability-files", "capability-stdout", "capability-stderr":
		return s
	}
	return "unavailable"
}

// OnlineCapabilityFacts describes only the generated public/synthetic bootstrap
// after WorkOnline has returned checked cleanup. It is failure diagnostic data,
// never a coding-agent result or new acceptance/recovery authority.
type OnlineCapabilityFacts struct {
	BootstrapExit, FileCount, StdoutBytes, StderrBytes int
	FilesMatch, SuccessMarker, ToolFailureMarker       bool
}

func (f *OnlineCapabilityFacts) closedText() string {
	if f == nil {
		return ""
	}
	if f.BootstrapExit < 0 || f.BootstrapExit > 124 || f.FileCount < 0 || f.FileCount > 128 || f.StdoutBytes < 0 || f.StdoutBytes > 16<<20 || f.StderrBytes < 0 || f.StderrBytes > 16<<20 {
		return "; capability-shape=unavailable"
	}
	return fmt.Sprintf("; capability-shape=exit:%d,files:%d,files-match:%t,stdout:%d,stderr:%d,pass-marker:%t,codex-tool-failed-marker:%t", f.BootstrapExit, f.FileCount, f.FilesMatch, f.StdoutBytes, f.StderrBytes, f.SuccessMarker, f.ToolFailureMarker)
}

func onlineCapabilityOutcome(result OnlineWorkResult, capability, policy []byte) error {
	detail := ""
	if result.ExitCode != 0 {
		detail = "capability-exit"
	} else if len(result.Files) != 2 || !bytes.Equal(result.Files["capability.txt"], capability) || !bytes.Equal(result.Files["online-policy.json"], policy) {
		detail = "capability-files"
	} else if string(result.Stdout) != "ANV_ONLINE_CAPABILITY_PASS\n" {
		detail = "capability-stdout"
	} else if len(result.Stderr) != 0 {
		detail = "capability-stderr"
	}
	if detail == "" {
		return nil
	}
	facts := &OnlineCapabilityFacts{BootstrapExit: result.ExitCode, FileCount: len(result.Files), StdoutBytes: len(result.Stdout), StderrBytes: len(result.Stderr), FilesMatch: len(result.Files) == 2 && bytes.Equal(result.Files["capability.txt"], capability) && bytes.Equal(result.Files["online-policy.json"], policy), SuccessMarker: string(result.Stdout) == "ANV_ONLINE_CAPABILITY_PASS\n", ToolFailureMarker: string(result.Stderr) == "ANV_CODEX_TOOL_CAPABILITY_FAILED\n"}
	return &OnlineRefusal{Transaction: result.Transaction, Phase: "agent-exec", Detail: detail, Capability: facts}
}

// OnlineFirewallFacts is error-only bounded shape information from the same
// already-read rule JSON. It contains no rule values, addresses, names, auth,
// source/config bytes or native action authority. Cleanup never grants success
// from this observation; the strict rule validator remains unchanged.
type OnlineFirewallFacts struct {
	Tables, Chains, Rules, Expressions                                 int
	ExpectedTables, ExpectedChains, ExpectedRules, ExpectedExpressions int
	NFProtoIPv4Matches, CTScalarStates, CTSetStates                    int
}

func (s *onlineSession) noteFirewallFailure(detail string, raw []byte, host, active bool) {
	previous := s.failureDetail
	s.refused(detail)
	if previous == "" && s.failureDetail == detail {
		s.firewallFacts = onlineFirewallShape(raw, s.table, s.bridge, s.policy, host, active)
	}
}

func (f *OnlineFirewallFacts) closedText() string {
	if f == nil {
		return ""
	}
	for _, n := range []int{f.Tables, f.Chains, f.Rules, f.Expressions, f.ExpectedTables, f.ExpectedChains, f.ExpectedRules, f.ExpectedExpressions, f.NFProtoIPv4Matches, f.CTScalarStates, f.CTSetStates} {
		if n < 0 || n > 4096 {
			return "; firewall-shape=unavailable"
		}
	}
	return fmt.Sprintf("; firewall-shape=tables:%d/%d,chains:%d/%d,rules:%d/%d,expressions:%d/%d,nfproto-ipv4:%d,ct-scalar:%d,ct-set:%d", f.Tables, f.ExpectedTables, f.Chains, f.ExpectedChains, f.Rules, f.ExpectedRules, f.Expressions, f.ExpectedExpressions, f.NFProtoIPv4Matches, f.CTScalarStates, f.CTSetStates)
}

func onlineFirewallShape(raw []byte, table, bridge string, policy OnlinePolicy, host, active bool) *OnlineFirewallFacts {
	if len(raw) == 0 || len(raw) > 131072 {
		return nil
	}
	if _, e := podmanJSON(raw); e != nil {
		return nil
	}
	var top struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(raw, &top) != nil || len(top.NFTables) > 256 {
		return nil
	}
	observed := &OnlineFirewallFacts{}
	count := func(objects []map[string]json.RawMessage, facts *OnlineFirewallFacts) bool {
		for _, object := range objects {
			for kind, raw := range object {
				switch kind {
				case "table":
					facts.Tables++
				case "chain":
					facts.Chains++
				case "rule":
					facts.Rules++
					var rule struct {
						Expr []map[string]json.RawMessage `json:"expr"`
					}
					if json.Unmarshal(raw, &rule) != nil || len(rule.Expr) > 1024 {
						return false
					}
					facts.Expressions += len(rule.Expr)
					if facts.Expressions > 4096 {
						return false
					}
					for _, expr := range rule.Expr {
						var match struct {
							Left struct {
								Meta *struct{ Key string }
								CT   *struct{ Key string }
							}
							Right json.RawMessage
						}
						if json.Unmarshal(expr["match"], &match) != nil {
							continue
						}
						var scalar string
						if match.Left.Meta != nil && match.Left.Meta.Key == "nfproto" && json.Unmarshal(match.Right, &scalar) == nil && (scalar == "ipv4" || scalar == "ip") {
							facts.NFProtoIPv4Matches++
						}
						if match.Left.CT != nil && match.Left.CT.Key == "state" {
							if json.Unmarshal(match.Right, &scalar) == nil {
								facts.CTScalarStates++
							} else {
								var set map[string]json.RawMessage
								if json.Unmarshal(match.Right, &set) == nil && set["set"] != nil {
									facts.CTSetStates++
								}
							}
						}
					}
				}
			}
		}
		return true
	}
	if !count(top.NFTables, observed) {
		return nil
	}
	want, _ := json.Marshal(onlineNftObjects(table, bridge, policy, host, active))
	var expectedObjects []map[string]json.RawMessage
	if json.Unmarshal(want, &expectedObjects) != nil {
		return nil
	}
	expected := &OnlineFirewallFacts{}
	if !count(expectedObjects, expected) {
		return nil
	}
	observed.ExpectedTables, observed.ExpectedChains, observed.ExpectedRules, observed.ExpectedExpressions = expected.Tables, expected.Chains, expected.Rules, expected.Expressions
	return observed
}
