package guard

import (
	"bytes"
	"encoding/json"
	"sort"
	"strconv"
)

type onlineTuple struct {
	address string
	port    uint16
}

func onlineTuples(policy OnlinePolicy) []onlineTuple {
	seen := map[string]bool{}
	var values []onlineTuple
	for _, d := range policy.Destinations {
		for _, a := range d.Addresses {
			key := a + ":" + strconv.Itoa(int(d.Port))
			if !seen[key] {
				seen[key] = true
				values = append(values, onlineTuple{a, d.Port})
			}
		}
	}
	sort.Slice(values, func(i, j int) bool {
		if values[i].address == values[j].address {
			return values[i].port < values[j].port
		}
		return values[i].address < values[j].address
	})
	return values
}

type nftObject map[string]any

func nftMatch(left any, right any) nftObject {
	return nftObject{"match": nftObject{"op": "==", "left": left, "right": right}}
}
func nftMeta(key string) nftObject { return nftObject{"meta": nftObject{"key": key}} }
func nftPayload(protocol, field string) nftObject {
	return nftObject{"payload": nftObject{"protocol": protocol, "field": field}}
}

// Each generated rule is a closed exact tuple, with no loopback/established
// catch-all and no DNS, IPv6, gateway, metadata or bridge-peer allowance.
// Typed ip-address and tcp-port payload expressions impose IPv4/TCP matching.
// nft1.0.9 readback omits a separate redundant meta-l4proto dependency; emit
// its exact native representation instead of accepting unknown expressions.
func onlineNftObjects(table, bridge string, policy OnlinePolicy, host, active bool) []nftObject {
	objects := []nftObject{{"table": nftObject{"family": "inet", "name": table}}}
	chain := func(name, hook string, priority int, verdict string) {
		objects = append(objects, nftObject{"chain": nftObject{"family": "inet", "table": table, "name": name, "type": "filter", "hook": hook, "prio": priority, "policy": verdict}})
	}
	rule := func(name string, expr ...any) {
		objects = append(objects, nftObject{"rule": nftObject{"family": "inet", "table": table, "chain": name, "expr": expr}})
	}
	if host {
		chain("input", "input", -300, "accept")
		chain("forward", "forward", -300, "accept")
		rule("input", nftMatch(nftMeta("iifname"), bridge), nftObject{"drop": nil})
		if active {
			for _, tuple := range onlineTuples(policy) {
				rule("forward", nftMatch(nftMeta("iifname"), bridge), nftMatch(nftPayload("ip", "daddr"), tuple.address), nftMatch(nftPayload("tcp", "dport"), tuple.port), nftObject{"accept": nil})
				rule("forward", nftMatch(nftMeta("oifname"), bridge), nftMatch(nftPayload("ip", "saddr"), tuple.address), nftMatch(nftPayload("tcp", "sport"), tuple.port), nftMatch(nftObject{"ct": nftObject{"key": "state"}}, "established"), nftObject{"accept": nil})
			}
		}
		rule("forward", nftMatch(nftMeta("iifname"), bridge), nftObject{"drop": nil})
		rule("forward", nftMatch(nftMeta("oifname"), bridge), nftObject{"drop": nil})
	} else {
		chain("input", "input", 0, "drop")
		chain("output", "output", 0, "drop")
		chain("forward", "forward", 0, "drop")
		for _, tuple := range onlineTuples(policy) {
			rule("output", nftMatch(nftPayload("ip", "daddr"), tuple.address), nftMatch(nftPayload("tcp", "dport"), tuple.port), nftObject{"accept": nil})
			rule("input", nftMatch(nftPayload("ip", "saddr"), tuple.address), nftMatch(nftPayload("tcp", "sport"), tuple.port), nftMatch(nftObject{"ct": nftObject{"key": "state"}}, "established"), nftObject{"accept": nil})
		}
	}
	return objects
}

func onlineNftProgram(table, bridge string, policy OnlinePolicy, host, active, replace bool) []byte {
	commands := []any{}
	if replace {
		commands = append(commands, nftObject{"delete": nftObject{"table": nftObject{"family": "inet", "name": table}}})
	}
	for _, object := range onlineNftObjects(table, bridge, policy, host, active) {
		operation := "add"
		if _, table := object["table"]; table {
			operation = "create" // add-table is idempotent; never adopt one.
		}
		commands = append(commands, nftObject{operation: object})
	}
	raw, _ := json.Marshal(nftObject{"nftables": commands})
	return raw
}

func validateOnlineNft(raw []byte, table, bridge string, policy OnlinePolicy, host, active bool) error {
	if len(raw) == 0 || len(raw) > 131072 {
		return errOnlinePolicy
	}
	if _, e := podmanJSON(raw); e != nil {
		return errOnlinePolicy
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(raw, &top) != nil || len(top) != 1 {
		return errOnlinePolicy
	}
	var objects []map[string]json.RawMessage
	if json.Unmarshal(top["nftables"], &objects) != nil || len(objects) > 256 {
		return errOnlinePolicy
	}
	actual := []nftObject{}
	for _, object := range objects {
		if len(object) != 1 {
			return errOnlinePolicy
		}
		for kind, rawValue := range object {
			if kind == "metainfo" {
				continue // Tool version is not action or rule authority.
			}
			if kind != "table" && kind != "chain" && kind != "rule" {
				return errOnlinePolicy
			}
			var value map[string]any
			decoder := json.NewDecoder(bytes.NewReader(rawValue))
			decoder.UseNumber()
			if decoder.Decode(&value) != nil {
				return errOnlinePolicy
			}
			delete(value, "handle")
			actual = append(actual, nftObject{kind: value})
		}
	}
	want, we := canonicalOnlineNft(onlineNftObjects(table, bridge, policy, host, active))
	got, ge := canonicalOnlineNft(actual)
	if we != nil || ge != nil || !bytes.Equal(got, want) {
		return errOnlinePolicy
	}
	return nil
}

// nft lists each chain followed by its rules, whereas the atomic input declares
// all chains first. Normalize only declaration order; rule order stays exact.
func canonicalOnlineNft(objects []nftObject) ([]byte, error) {
	var table nftObject
	chains := map[string]nftObject{}
	rules := map[string][]nftObject{}
	for _, object := range objects {
		if len(object) != 1 {
			return nil, errOnlinePolicy
		}
		for kind, raw := range object {
			value, ok := raw.(map[string]any)
			if !ok {
				if named, yes := raw.(nftObject); yes {
					value, ok = map[string]any(named), true
				}
			}
			if !ok {
				return nil, errOnlinePolicy
			}
			switch kind {
			case "table":
				if table != nil {
					return nil, errOnlinePolicy
				}
				table = object
			case "chain":
				name, ok := value["name"].(string)
				if !ok || chains[name] != nil {
					return nil, errOnlinePolicy
				}
				chains[name] = object
			case "rule":
				name, ok := value["chain"].(string)
				if !ok {
					return nil, errOnlinePolicy
				}
				rules[name] = append(rules[name], object)
			default:
				return nil, errOnlinePolicy
			}
		}
	}
	if table == nil {
		return nil, errOnlinePolicy
	}
	for name := range rules {
		if chains[name] == nil {
			return nil, errOnlinePolicy
		}
	}
	names := make([]string, 0, len(chains))
	for name := range chains {
		names = append(names, name)
	}
	sort.Strings(names)
	result := []nftObject{table}
	for _, name := range names {
		result = append(result, chains[name])
		result = append(result, rules[name]...)
	}
	return json.Marshal(result)
}

func onlineTableAbsent(raw []byte, name string) bool {
	if len(raw) == 0 || len(raw) > 131072 {
		return false
	}
	if _, e := podmanJSON(raw); e != nil {
		return false
	}
	var fields map[string]json.RawMessage
	var objects []map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 1 || json.Unmarshal(fields["nftables"], &objects) != nil || objects == nil || len(objects) > 4096 {
		return false
	}
	for _, object := range objects {
		if len(object) != 1 {
			return false
		}
		for kind, value := range object {
			if kind == "metainfo" {
				continue
			}
			if kind != "table" {
				return false
			}
			var table struct{ Family, Name string }
			if json.Unmarshal(value, &table) != nil || table.Family == "" || table.Name == "" || table.Family == "inet" && table.Name == name {
				return false
			}
		}
	}
	return true
}
