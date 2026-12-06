package guard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestOnlineFirewallCapturedKernelTCPShape(t *testing.T) {
	// Exact fixed-public table JSON from native nft1.0.9 run47274279215,
	// API ZIP SHA256 1ad71927b56e379149cb0516a415be9480d43ff10628b05141922accdac95a25.
	raw, e := os.ReadFile("testdata/online-nft-1.0.9-synthetic.json")
	if e != nil {
		t.Fatal(e)
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != "71157885373d93a832d5a8d05060822cb5101720ac48f9c98578880e25114b50" {
		t.Fatal("captured kernel fixture changed")
	}
	policy := OnlinePolicy{OnlinePolicyKind, []OnlineDestination{{"anv.example", []string{"1.1.1.1"}, 443}}}
	table := "anv_online_synthetic_roundtrip"
	if validateOnlineNft(raw, table, "unused", policy, false, true) != nil {
		t.Fatal("actual captured TCP/IP payload schema refused")
	}
	for _, mode := range []string{"udp", "ipv6", "missing-ip", "missing-port", "wrong-ip", "wrong-port", "port-set", "missing-ct", "new-ct", "ct-set", "wrong-verdict", "extra-expression", "redundant-meta", "extra-nfproto", "duplicate-json"} {
		t.Run(mode, func(t *testing.T) {
			var top map[string]any
			if json.Unmarshal(raw, &top) != nil {
				t.Fatal("fixture")
			}
			baseline, _ := json.Marshal(top)
			var input, output map[string]any
			for _, object := range top["nftables"].([]any) {
				if rule, ok := object.(map[string]any)["rule"].(map[string]any); ok {
					if rule["chain"] == "input" {
						input = rule
					}
					if rule["chain"] == "output" {
						output = rule
					}
				}
			}
			if input == nil || output == nil {
				t.Fatal("captured rule associations")
			}
			out, in := output["expr"].([]any), input["expr"].([]any)
			match := func(expr any) map[string]any { return expr.(map[string]any)["match"].(map[string]any) }
			switch mode {
			case "udp":
				match(out[1])["left"].(map[string]any)["payload"].(map[string]any)["protocol"] = "udp"
			case "ipv6":
				match(out[0])["left"].(map[string]any)["payload"].(map[string]any)["protocol"] = "ip6"
				match(out[0])["right"] = "2001:4860:4860::8888"
			case "missing-ip":
				output["expr"] = out[1:]
			case "missing-port":
				output["expr"] = append(out[:1:1], out[2:]...)
			case "wrong-ip":
				match(out[0])["right"] = "127.0.0.1"
			case "wrong-port":
				match(out[1])["right"] = 80
			case "port-set":
				match(out[1])["right"] = map[string]any{"set": []any{443, 8443}}
			case "missing-ct":
				input["expr"] = append(in[:2:2], in[3:]...)
			case "new-ct":
				match(in[2])["right"] = "new"
			case "ct-set":
				match(in[2])["right"] = map[string]any{"set": []any{"established", "related"}}
			case "wrong-verdict":
				output["expr"] = append(out[:2:2], map[string]any{"drop": nil})
			case "extra-expression":
				output["expr"] = append(out, map[string]any{"counter": nil})
			case "redundant-meta":
				output["expr"] = append([]any{nftMatch(nftMeta("l4proto"), "tcp")}, out...)
			case "extra-nfproto":
				output["expr"] = append([]any{nftMatch(nftMeta("nfproto"), "ipv4")}, out...)
			}
			changed, _ := json.Marshal(top)
			if mode == "duplicate-json" {
				changed = append([]byte(`{"nftables":[],`), changed[1:]...)
			}
			if bytes.Equal(changed, baseline) {
				t.Fatal("nonvacuous mutation required")
			}
			if validateOnlineNft(changed, table, "unused", policy, false, true) == nil {
				t.Fatal("unrecognized or widened semantic schema admitted")
			}
		})
	}
}
