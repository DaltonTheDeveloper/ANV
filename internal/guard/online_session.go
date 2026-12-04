package guard

import (
	"context"
	"encoding/json"
	"os"
	"strings"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

type onlineTool struct {
	name string
	file *os.File
	info os.FileInfo
}

type onlineSession struct {
	phase, failurePhase                                     string
	failureDetail                                           string
	firewallFacts                                           *OnlineFirewallFacts
	policy                                                  OnlinePolicy
	interactive                                             bool
	auth                                                    LimitedProviderAuth
	client                                                  runtimeClient
	native                                                  *nativeChangesSession
	transaction, image, network, networkID, bridge, table   string
	journal                                                 *workJournal
	inspection                                              *onlineInspectionPolicy
	nft, nsenter                                            *onlineTool
	netns                                                   *os.File
	netnsID                                                 string
	bridgeFile                                              *os.File
	bridgeInfo                                              os.FileInfo
	bridgeIndex                                             int
	hostNetns, hostDaemonPIDFD                              *os.File
	hostNetnsID                                             string
	authDirectory                                           *os.File
	authMountID                                             uint64
	authStamp                                               nativeDirIdentity
	hostAcknowledged, networkAttempted, networkAcknowledged bool
	volumeAttempted, volumeAcknowledged                     bool
	containerAttempted, containerAcknowledged               bool
	active, finished                                        bool
	revocationAttempted, revoked                            bool
	finishErr                                               error
}

func (s *onlineSession) refused(detail string) error {
	if s.failureDetail == "" && !(s.phase == "cleanup" && s.failurePhase != "" && s.failurePhase != "cleanup") {
		s.failureDetail = closedOnlineDetail(detail)
	}
	return errOnlinePolicy
}

func (s *onlineSession) noteFailure(phase string) {
	if s.failurePhase == "" && closedOnlinePhase(phase) != "unavailable" {
		s.failurePhase = phase
	}
}

func (s *onlineSession) beginCleanup(err error) {
	if err != nil {
		s.noteFailure(s.phase)
	}
	s.phase = "cleanup"
}

func (s *onlineSession) unresolvedAllocation() bool {
	return s.networkAttempted && !s.networkAcknowledged || s.volumeAttempted && !s.volumeAcknowledged || s.containerAttempted && !s.containerAcknowledged
}

func (s *onlineSession) arguments(args []string) ([]string, error) {
	if s.inspection == nil || !s.networkAcknowledged || len(args) < 3 {
		return nil, errOnlinePolicy
	}
	result := append([]string(nil), args...)
	replaced := 0
	for i, arg := range result {
		if arg == "--network=none" {
			result[i] = "--network=" + s.network
			replaced++
		}
	}
	if replaced != 1 {
		return nil, errOnlinePolicy
	}
	extra := []string{"--dns=127.0.0.1", "--tmpfs=" + onlineAuthMount + ":" + onlineAuthOptions}
	for _, host := range s.inspection.hosts {
		extra = append(extra, "--add-host="+host)
	}
	index := len(result) - 2
	return append(append(append([]string{}, result[:index]...), extra...), result[index:]...), nil
}

func (s *onlineSession) inspect(ctx context.Context, cid, volume, mountpoint string) error {
	raw, e := dockerOutput(ctx, s.client, "inspect", cid)
	if e != nil || validateDockerInspectionPolicy(raw, nil, volume, mountpoint, s.inspection) != nil {
		return errOnlinePolicy
	}
	return nil
}

func (s *onlineSession) openJournal(ctx context.Context, directory string) error {
	j, e := journalRoot(directory)
	if e != nil {
		return errOnlinePolicy
	}
	s.journal = j
	j.intent.Transaction = s.transaction
	j.intent.Image = s.image
	j.intent.Engine, e = dockerEngine(ctx, s.client)
	if e != nil {
		return errOnlinePolicy
	}
	j.lease, e = securefs.OpenRootFile(j.root, s.transaction+".lease", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil || !securefs.Private(j.lease, false) || journalLock(j.lease) != nil || j.lease.Sync() != nil || securefs.SyncDirectory(j.root) != nil {
		return errOnlinePolicy
	}
	leaseID, e := securefs.Identity(j.lease)
	if e != nil {
		return errOnlinePolicy
	}
	// Different filename and closed kind: legacy offline recovery cannot load
	// this as a V1 intent or authorize online network/auth cleanup.
	kind := "anv-direct-online-workspace-1"
	if s.interactive {
		kind = "anv-direct-online-pty-workspace-1"
	}
	intent := struct {
		Version     int    `json:"version"`
		Kind        string `json:"kind"`
		Backend     string `json:"backend"`
		Endpoint    string `json:"endpoint"`
		Engine      string `json:"engine_sha256"`
		Image       string `json:"image"`
		Transaction string `json:"transaction"`
		Root        string `json:"root_identity"`
		Lease       string `json:"lease_identity"`
		Network     string `json:"network"`
		Bridge      string `json:"bridge"`
		Firewall    string `json:"firewall"`
		Policy      string `json:"policy_sha256"`
	}{1, kind, "docker", "unix:///var/run/docker.sock", j.intent.Engine, s.image, s.transaction, j.rootID, leaseID, s.network, s.bridge, s.table, onlinePolicyHash(s.policy)}
	raw, e := json.Marshal(intent)
	if e != nil || j.write(".online.intent.json", raw) != nil {
		return errOnlinePolicy
	}
	return nil
}

func (s *onlineSession) recordVolume(mountpoint string) error {
	s.volumeAcknowledged = true
	s.journal.volumePath = mountpoint
	return s.journal.write(".online.volume", []byte(mountpoint))
}

func (s *onlineSession) recordContainer(cid string) error {
	if !regexpContainerID(cid) {
		return errOnlinePolicy
	}
	s.containerAcknowledged = true
	s.journal.cid = cid
	return s.journal.write(".online.container", []byte(cid))
}

func (s *onlineSession) closeJournal() error {
	if s.journal == nil {
		return nil
	}
	var e error
	if s.journal.lease != nil && s.journal.lease.Close() != nil {
		e = errOnlinePolicy
	}
	if s.journal.root.Close() != nil {
		e = errOnlinePolicy
	}
	s.journal = nil
	return e
}

func onlineTrimID(raw []byte) (string, error) {
	id := strings.TrimSpace(string(raw))
	if !regexpContainerID(id) {
		return "", errOnlinePolicy
	}
	return id, nil
}
