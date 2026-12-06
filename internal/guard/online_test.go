package guard

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestOnlineRefusalPhaseHintsAreClosedAndSticky(t *testing.T) {
	for _, phase := range []string{"preflight", "network-allocation", "host-firewall", "container-capture", "netns-firewall", "auth-intake", "agent-exec", "cleanup"} {
		e := &OnlineRefusal{Transaction: strings.Repeat("a", 32), Phase: phase}
		if !errors.Is(e, Err) || !strings.Contains(e.Error(), "("+phase+")") {
			t.Fatal("closed phase/class missing")
		}
	}
	bad := &OnlineRefusal{Phase: "synthetic-private-provider-secret"}
	if strings.Contains(bad.Error(), "synthetic-private") || !strings.Contains(bad.Error(), "(unavailable)") {
		t.Fatal("untrusted phase printed")
	}
	s := &onlineSession{phase: "agent-exec"}
	s.beginCleanup(Err)
	s.noteFailure("cleanup")
	if s.failurePhase != "agent-exec" || s.phase != "cleanup" {
		t.Fatal("cleanup masked original failure phase")
	}
	s = &onlineSession{phase: "agent-exec"}
	s.beginCleanup(nil)
	s.noteFailure("cleanup")
	if s.failurePhase != "cleanup" {
		t.Fatal("cleanup-only failure misclassified")
	}
}

func onlineTestPolicy() OnlinePolicy {
	return OnlinePolicy{OnlinePolicyKind, []OnlineDestination{{"api.example.org", []string{"8.8.4.4", "1.1.1.1"}, 443}}}
}

func TestOnlinePolicyExplicitPublicPinsAndCredentialDomain(t *testing.T) {
	p := onlineTestPolicy()
	if ValidateOnlinePolicy(p) != nil {
		t.Fatal("public pinned policy refused")
	}
	for _, address := range []string{"0.0.0.0", "10.1.2.3", "100.64.1.1", "127.0.0.1", "169.254.169.254", "172.17.0.1", "192.168.1.1", "192.0.2.1", "198.18.1.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "255.255.255.255", "::1", "2001:4860:4860::8888", "::ffff:8.8.8.8", "8.8.8.8/32", "8.8.8.8\n"} {
		bad := copyOnlinePolicy(p)
		bad.Destinations[0].Addresses = []string{address}
		if ValidateOnlinePolicy(bad) == nil {
			t.Fatal("non-public/non-IPv4 pin accepted", address)
		}
	}
	for _, host := range []string{"localhost", "API.EXAMPLE.ORG", "api.example.org.", "8.8.4.4", "a..example.org", "x\n.example.org", "-x.example.org", "a_1.example.org"} {
		bad := copyOnlinePolicy(p)
		bad.Destinations[0].Host = host
		if ValidateOnlinePolicy(bad) == nil {
			t.Fatal("invalid host mapping accepted")
		}
	}
	for _, port := range []uint16{0, 53, 853} {
		bad := copyOnlinePolicy(p)
		bad.Destinations[0].Port = port
		if ValidateOnlinePolicy(bad) == nil {
			t.Fatal("DNS/unbounded port accepted")
		}
	}
	owned := copyOnlinePolicy(p)
	p.Destinations[0].Addresses[0] = "127.0.0.1"
	if ValidateOnlinePolicy(owned) != nil || ValidateOnlinePolicy(p) == nil {
		t.Fatal("caller slice aliases retained policy")
	}
	good := LimitedProviderAuth{LimitedProviderAuthPurpose, "openai-codex", []byte("sk-synthetic-limited-provider-token")}
	if !validLimitedProviderAuth(good) {
		t.Fatal("explicit limited credential refused")
	}
	for _, bad := range []LimitedProviderAuth{{"project-key", good.Provider, good.Token}, {good.Purpose, "ambient", good.Token}, {good.Purpose, good.Provider, nil}, {good.Purpose, good.Provider, []byte("secret\n")}, {good.Purpose, good.Provider, []byte("secret value")}, {good.Purpose, good.Provider, bytes.Repeat([]byte{'x'}, 16385)}} {
		if validLimitedProviderAuth(bad) {
			t.Fatal("unapproved credential domain/size accepted")
		}
	}
	for _, token := range []string{"sk-key", "sk-secret\nvalue", "sk-secret value", "sk-secret{value}", `{"kind":"anv-remote-worker-transport-key-1","seed":"synthetic"}`} {
		bad := good
		bad.Token = []byte(token)
		if ValidateLimitedProviderAuth(bad) == nil {
			t.Fatal("structured/non-current key grammar accepted")
		}
	}
}

func TestOnlineCredentialMountKernelPolicy(t *testing.T) {
	positive := "10 1 0:1 / / ro - overlay overlay ro\n11 10 0:7 / /anv-agent-auth rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,size=16384k,mode=700,uid=65534,gid=65534\n"
	if validateOnlineAuthMount([]byte(positive), 11, "0:7") != nil {
		t.Fatal("private credential tmpfs refused")
	}
	for _, pair := range [][2]string{{"noexec,", ""}, {"nosuid,", ""}, {"nodev,", ""}, {"16384k", "131072k"}, {"mode=700", "mode=755"}, {"uid=65534", "uid=0"}, {"gid=65534", "gid=0"}, {"11 10", "12 10"}, {"0:7", "0:8"}, {" - tmpfs tmpfs", " shared:5 - tmpfs tmpfs"}, {"/anv-agent-auth ", "/anv-agent-auth/alias "}} {
		if validateOnlineAuthMount([]byte(strings.Replace(positive, pair[0], pair[1], 1)), 11, "0:7") == nil {
			t.Fatal("unsafe credential mount accepted", pair)
		}
	}
	if validateOnlineAuthMount([]byte(positive+"12 11 0:8 / /anv-agent-auth/child rw - tmpfs tmpfs rw\n"), 11, "0:7") == nil {
		t.Fatal("child mount accepted")
	}
}

func TestOnlineFirewallExclusiveClosedRules(t *testing.T) {
	policy := onlineTestPolicy()
	table, bridge := "anv_online_"+strings.Repeat("a", 32), "anvo"+strings.Repeat("a", 11)
	for _, host := range []bool{false, true} {
		for _, active := range []bool{false, true} {
			program := onlineNftProgram(table, bridge, policy, host, active, false)
			var input struct {
				NFTables []map[string]json.RawMessage `json:"nftables"`
			}
			if json.Unmarshal(program, &input) != nil || input.NFTables[0]["create"] == nil || input.NFTables[0]["add"] != nil {
				t.Fatal("table creation is not exclusive")
			}
			objects := onlineNftObjects(table, bridge, policy, host, active)
			raw, _ := json.Marshal(nftObject{"nftables": objects})
			if validateOnlineNft(raw, table, bridge, policy, host, active) != nil {
				t.Fatal("closed firewall list refused")
			}
			for _, mode := range []string{"allow-default", "extra-rule", "missing-chain", "wrong-ip", "wrong-port", "wrong-interface", "duplicate-json"} {
				var changed []nftObject
				json.Unmarshal(raw, &struct {
					NFTables *[]nftObject `json:"nftables"`
				}{&changed})
				switch mode {
				case "allow-default":
					changed[1]["chain"].(map[string]any)["policy"] = "accept"
					if host {
						changed[1]["chain"].(map[string]any)["policy"] = "drop"
					}
				case "extra-rule":
					changed = append(changed, nftObject{"rule": nftObject{"family": "inet", "table": table, "chain": "input", "expr": []any{nftObject{"accept": nil}}}})
				case "missing-chain":
					changed = append(changed[:1], changed[2:]...)
				}
				mutant, _ := json.Marshal(nftObject{"nftables": changed})
				switch mode {
				case "wrong-ip":
					if host && !active {
						continue
					}
					mutant = bytes.Replace(mutant, []byte(`"1.1.1.1"`), []byte(`"127.0.0.1"`), 1)
				case "wrong-port":
					if host && !active {
						continue
					}
					mutant = bytes.Replace(mutant, []byte(`"right":443`), []byte(`"right":53`), 1)
				case "wrong-interface":
					if !host {
						continue
					}
					mutant = bytes.Replace(mutant, []byte(bridge), []byte("lo"), 1)
				case "duplicate-json":
					mutant = append([]byte(`{"nftables":[],`), mutant[1:]...)
				}
				if validateOnlineNft(mutant, table, bridge, policy, host, active) == nil {
					t.Fatal("mutated firewall accepted", host, active, mode)
				}
			}
		}
	}
}

func TestOnlineInspectionSeparateFromOffline(t *testing.T) {
	for _, mutation := range []string{"positive", "dns", "extra-host", "network-id", "extra-network", "auth-tmpfs", "host-bind", "env", "IPv6-network"} {
		t.Run(mutation, func(t *testing.T) {
			row, cid, tx, image, volume, mountpoint := changesInspection(t)
			policy := &onlineInspectionPolicy{"anv-online-" + tx, strings.Repeat("e", 64), onlineHosts(onlineTestPolicy())}
			h := row["HostConfig"].(map[string]any)
			h["NetworkMode"], h["Dns"], h["ExtraHosts"] = policy.network, []string{"127.0.0.1"}, policy.hosts
			h["Tmpfs"] = map[string]string{onlineAuthMount: onlineAuthOptions}
			networks := map[string]any{policy.network: map[string]any{"NetworkID": policy.networkID}}
			row["NetworkSettings"] = map[string]any{"Networks": networks, "Ports": map[string]any{}}
			switch mutation {
			case "dns":
				h["Dns"] = []string{"8.8.8.8"}
			case "extra-host":
				h["ExtraHosts"] = []string{"host.docker.internal:host-gateway"}
			case "network-id":
				networks[policy.network] = map[string]any{"NetworkID": strings.Repeat("f", 64)}
			case "extra-network", "IPv6-network":
				networks["unowned"] = map[string]any{"NetworkID": strings.Repeat("f", 64)}
			case "auth-tmpfs":
				h["Tmpfs"] = map[string]string{onlineAuthMount: "rw,size=64g"}
			case "host-bind":
				h["Binds"] = []string{"/:/host"}
			case "env":
				row["Config"].(map[string]any)["Env"] = []string{"OPENAI_API_KEY=not-allowed-in-inspect"}
			}
			raw, _ := json.Marshal([]any{row})
			if validateDockerInspection(raw, nil, volume, mountpoint) == nil {
				t.Fatal("offline validator accepted online resources")
			}
			pid, e := dockerChangesPIDPolicy(raw, cid, tx, image, volume, mountpoint, true, policy)
			if mutation == "positive" {
				if e != nil || pid != 1234 {
					t.Fatal("explicit online policy refused", e)
				}
			} else if e == nil {
				t.Fatal("unsafe online inspection accepted")
			}
		})
	}
}
