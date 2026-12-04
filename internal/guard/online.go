package guard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"sort"
	"strings"
	"unicode/utf8"
)

const OnlinePolicyKind = "anv-direct-ip-egress-1"
const LimitedProviderAuthPurpose = "separate-limited-agent-account"
const onlineAuthMount = "/anv-agent-auth"
const onlineAuthOptions = "rw,nosuid,nodev,noexec,size=16777216,mode=0700,uid=65534,gid=65534"
const onlineCapabilityBytes = "ANV direct online capability control\n"

// OnlineDestination authorizes exact public IPv4/TCP tuples. Host supplies an
// immutable hosts-file mapping, not a TLS-domain or shared-CDN authorization.
// The guest has no DNS or IPv6 permission. Addresses are owner-approved pins.
type OnlineDestination struct {
	Host      string   `json:"host"`
	Addresses []string `json:"addresses"`
	Port      uint16   `json:"port"`
}

type OnlinePolicy struct {
	Kind         string              `json:"kind"`
	Destinations []OnlineDestination `json:"destinations"`
}

// LimitedProviderAuth is an intentionally agent-readable, separately limited
// provider credential. It is never a project/vault key, ambient environment,
// workspace input, journal value, host mount or credential-forwarding proxy.
type LimitedProviderAuth struct {
	Purpose  string
	Provider string
	Token    []byte
}

type OnlineWorkResult struct {
	Files       map[string][]byte
	Stdout      []byte
	Stderr      []byte
	ExitCode    int
	Transaction string
}

type OnlineRefusal struct {
	Transaction string
	Phase       string
	Detail      string
	Firewall    *OnlineFirewallFacts
}

func closedOnlinePhase(phase string) string {
	switch phase {
	case "preflight", "network-allocation", "host-firewall", "container-capture", "netns-firewall", "auth-intake", "agent-exec", "cleanup":
		return phase
	}
	return "unavailable"
}

func (r *OnlineRefusal) Error() string {
	phase := closedOnlinePhase(r.Phase)
	hint := ""
	if r.Detail != "" {
		hint = "; detail=" + closedOnlineDetail(r.Detail)
	}
	if r.Firewall != nil {
		hint += r.Firewall.closedText()
	}
	if len(r.Transaction) == 32 && podmanTransaction("org.anv.run", r.Transaction) {
		return "online workspace refused (" + phase + "); retain transaction " + r.Transaction + hint + "; no result or automatic recovery authority"
	}
	return "online workspace refused (" + phase + "); retain selected runtime state" + hint + "; no result or automatic recovery authority"
}
func (r *OnlineRefusal) Unwrap() error { return Err }

var onlineDeniedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func onlinePublicAddress(s string) bool {
	a, e := netip.ParseAddr(s)
	if e != nil || !a.Is4() || a.String() != s || !a.IsGlobalUnicast() {
		return false
	}
	for _, p := range onlineDeniedPrefixes {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

func onlinePrivateSubnet(subnet, gateway string) bool {
	p, e := netip.ParsePrefix(subnet)
	g, ge := netip.ParseAddr(gateway)
	return e == nil && ge == nil && p.Addr().Is4() && p.Addr().IsPrivate() && p.Masked() == p && p.Bits() >= 16 && p.Bits() <= 30 && g.Is4() && g.IsPrivate() && p.Contains(g)
}

func onlineHost(s string) bool {
	if len(s) < 3 || len(s) > 253 || s != strings.ToLower(s) || !strings.Contains(s, ".") {
		return false
	}
	if _, e := netip.ParseAddr(s); e == nil {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func ValidateOnlinePolicy(p OnlinePolicy) error {
	if p.Kind != OnlinePolicyKind || len(p.Destinations) < 1 || len(p.Destinations) > 8 {
		return Err
	}
	hosts, total := map[string]bool{}, 0
	for _, d := range p.Destinations {
		if !onlineHost(d.Host) || hosts[d.Host] || d.Port == 0 || d.Port == 53 || d.Port == 853 || len(d.Addresses) == 0 || len(d.Addresses) > 8 {
			return Err
		}
		hosts[d.Host] = true
		seen := map[string]bool{}
		for _, address := range d.Addresses {
			if !onlinePublicAddress(address) || seen[address] {
				return Err
			}
			seen[address] = true
			total++
		}
	}
	if total > 32 {
		return Err
	}
	return nil
}

func validLimitedProviderAuth(a LimitedProviderAuth) bool {
	return ValidateLimitedProviderAuth(a) == nil
}

// ValidateLimitedProviderAuth accepts only the current Codex API-key grammar.
// It rejects other key documents; syntax cannot prove separate-account scope.
// The owner must explicitly attest that scope, and no vault key is selected.
func ValidateLimitedProviderAuth(a LimitedProviderAuth) error {
	if a.Purpose != LimitedProviderAuthPurpose || a.Provider != "openai-codex" || len(a.Token) < 8 || len(a.Token) > 16384 || !bytes.HasPrefix(a.Token, []byte("sk-")) {
		return Err
	}
	for _, b := range a.Token {
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '-') {
			return Err
		}
	}
	return nil
}

func copyOnlinePolicy(p OnlinePolicy) OnlinePolicy {
	q := OnlinePolicy{Kind: p.Kind}
	for _, d := range p.Destinations {
		q.Destinations = append(q.Destinations, OnlineDestination{d.Host, append([]string(nil), d.Addresses...), d.Port})
	}
	return q
}

func onlinePolicyHash(p OnlinePolicy) string {
	raw, _ := json.Marshal(p)
	s := sha256.Sum256(raw)
	return hex.EncodeToString(s[:])
}

func onlineHosts(p OnlinePolicy) []string {
	var values []string
	for _, d := range p.Destinations {
		for _, a := range d.Addresses {
			values = append(values, d.Host+":"+a)
		}
	}
	sort.Strings(values)
	return values
}

// WorkOnlineChangesWithState is an explicit native-Linux direct-online mode.
// Offline Work validators and V1 recovery authority are unchanged. Auth is copied
// only after the owned network policy is installed/verified, outside /work.
// Results and captured output become usable only after checked exact cleanup.
func WorkOnlineChangesWithState(ctx context.Context, state, image string, files map[string][]byte, candidates, argv []string, policy OnlinePolicy, auth LimitedProviderAuth) (result OnlineWorkResult, err error) {
	if ctx == nil || ctx.Err() != nil || CheckOnlineOwnerPlatform() != nil || state == "" || !imageID.MatchString(image) || ValidateOnlinePolicy(policy) != nil || !validLimitedProviderAuth(auth) || !validChangeCandidates(files, candidates) {
		return result, &OnlineRefusal{Phase: "preflight"}
	}
	if len(argv) != 3 || argv[0] != "/usr/local/libexec/anv-codex-agent" || argv[1] != "--task" || len(argv[2]) < 1 || len(argv[2]) > 12000 || !utf8.ValidString(argv[2]) || strings.ContainsRune(argv[2], 0) {
		return result, &OnlineRefusal{Phase: "preflight"}
	}
	if strings.Contains(argv[2], string(auth.Token)) {
		return result, &OnlineRefusal{Phase: "preflight"}
	}
	for _, b := range files {
		if bytes.Contains(b, auth.Token) {
			return result, &OnlineRefusal{Phase: "preflight"}
		}
	}
	owned := LimitedProviderAuth{auth.Purpose, auth.Provider, append([]byte(nil), auth.Token...)}
	defer clear(owned.Token)
	online := &onlineSession{policy: copyOnlinePolicy(policy), auth: owned, phase: "preflight"}
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	stdout, stderr := &boundedBuffer{limit: 16 << 20, cancel: cancel}, &boundedBuffer{limit: 16 << 20, cancel: cancel}
	defer func() { clear(stdout.buffer.Bytes()); clear(stderr.buffer.Bytes()) }()
	r, e := workWithRuntimeOptions(child, state, image, files, candidates, argv, bytes.NewReader(nil), stdout, stderr, false, online)
	if e != nil || ctx.Err() != nil || stdout.exceeded || stderr.exceeded {
		phase := online.failurePhase
		if phase == "" {
			phase = online.phase
		}
		return result, &OnlineRefusal{Transaction: online.transaction, Phase: phase, Detail: online.failureDetail, Firewall: online.firewallFacts}
	}
	for _, b := range r.Files {
		if bytes.Contains(b, owned.Token) {
			return result, &OnlineRefusal{Transaction: online.transaction, Phase: "auth-intake"}
		}
	}
	if bytes.Contains(stdout.Bytes(), owned.Token) || bytes.Contains(stderr.Bytes(), owned.Token) {
		return result, &OnlineRefusal{Transaction: online.transaction, Phase: "auth-intake"}
	}
	return OnlineWorkResult{r.Files, append([]byte{}, stdout.Bytes()...), append([]byte{}, stderr.Bytes()...), r.ExitCode, online.transaction}, nil
}

var errOnlinePolicy = errors.New("online network or credential custody refused")

// CheckOnlineChangesWithState verifies the same actual network/work/cleanup
// policy with fixed public data and a synthetic credential. The reviewed image
// wrapper must implement this reserved TLS-only mode before reading auth.
// It does not invoke a provider API or attest that a real agent account works.
func CheckOnlineChangesWithState(ctx context.Context, state, image string, policy OnlinePolicy) error {
	raw, e := json.Marshal(policy)
	if e != nil || ValidateOnlinePolicy(policy) != nil {
		return &OnlineRefusal{Phase: "preflight"}
	}
	raw = append(raw, '\n') // Generated public file follows reviewed-text convention.
	files := map[string][]byte{"capability.txt": []byte(onlineCapabilityBytes), "online-policy.json": raw}
	result, e := WorkOnlineChangesWithState(ctx, state, image, files, []string{"capability.txt", "online-policy.json"}, []string{"/usr/local/libexec/anv-codex-agent", "--task", "ANV_ONLINE_CAPABILITY"}, policy, LimitedProviderAuth{LimitedProviderAuthPurpose, "openai-codex", []byte("sk-anv-synthetic-capability-only-not-a-provider-key")})
	if e != nil {
		return e
	}
	if result.ExitCode != 0 || len(result.Files) != 2 || !bytes.Equal(result.Files["capability.txt"], files["capability.txt"]) || !bytes.Equal(result.Files["online-policy.json"], raw) || string(result.Stdout) != "ANV_ONLINE_CAPABILITY_PASS\n" || len(result.Stderr) != 0 {
		return &OnlineRefusal{Transaction: result.Transaction, Phase: "agent-exec"}
	}
	return nil
}
