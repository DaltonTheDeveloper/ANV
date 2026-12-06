package guard

import (
	"encoding/json"
	"sort"
)

type onlineInspectionPolicy struct {
	network, networkID string
	hosts              []string
}

func (p *onlineInspectionPolicy) validate(raw []byte) error {
	if p == nil || !validOnlineNetworkName(p.network) || !regexpContainerID(p.networkID) || len(raw) > 131072 {
		return Err
	}
	if _, e := podmanJSON(raw); e != nil {
		return Err
	}
	var rows []struct {
		State      struct{ Running *bool }
		HostConfig struct {
			Dns, DnsOptions, DnsSearch, ExtraHosts, Links []string
			PortBindings                                  map[string]json.RawMessage
		}
		NetworkSettings struct {
			Ports    map[string]json.RawMessage
			Networks map[string]struct{ NetworkID string }
		}
	}
	if json.Unmarshal(raw, &rows) != nil || len(rows) != 1 {
		return Err
	}
	r := rows[0]
	if len(r.HostConfig.Dns) != 1 || r.HostConfig.Dns[0] != "127.0.0.1" || len(r.HostConfig.DnsOptions) != 0 || len(r.HostConfig.DnsSearch) != 0 || len(r.HostConfig.Links) != 0 || len(r.HostConfig.PortBindings) != 0 || len(r.NetworkSettings.Ports) != 0 || len(r.NetworkSettings.Networks) != 1 {
		return Err
	}
	actual, ok := r.NetworkSettings.Networks[p.network]
	if !ok || r.State.Running == nil || actual.NetworkID != p.networkID && (*r.State.Running || actual.NetworkID != "") {
		return Err
	}
	hosts := append([]string(nil), r.HostConfig.ExtraHosts...)
	sort.Strings(hosts)
	if len(hosts) != len(p.hosts) {
		return Err
	}
	for i := range hosts {
		if hosts[i] != p.hosts[i] {
			return Err
		}
	}
	return nil
}

func validOnlineNetworkName(name string) bool {
	const prefix = "anv-online-"
	return len(name) == len(prefix)+32 && name[:len(prefix)] == prefix && podmanTransaction("org.anv.run", name[len(prefix):])
}
