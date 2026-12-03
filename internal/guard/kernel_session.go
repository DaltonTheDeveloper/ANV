package guard

import (
	"context"
	"os"
)

// Retained native custody is internal and cannot be serialized or resurrected
// by recovery. Fresh measurements remain required at every running/frozen gate.
type kernelSession struct {
	api       *podmanAPI
	service   string
	id        string
	workspace kernelWorkspace
	identity  kernelIdentity
	data      *os.File
	lifetime  kernelLifetime
	parent    volumeParentCustody
	closed    bool
}

type nativeDirIdentity struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Mode   uint32 `json:"mode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
}

func (i nativeDirIdentity) approved(sandbox bool) bool {
	// The mode includes native S_IFDIR. No setid/sticky directory is admitted.
	if i.Inode == 0 || i.Mode&0170000 != 0040000 || i.Mode&07000 != 0 {
		return false
	}
	if sandbox {
		return i.UID == 65534 && i.GID == 65534 && i.Mode&07777 == 0700
	}
	return i.UID == 0 && i.Mode&0022 == 0
}

type volumeParentIdentity struct {
	Root    nativeDirIdentity `json:"root"`
	Graph   nativeDirIdentity `json:"graph"`
	Volumes nativeDirIdentity `json:"volumes"`
	Parent  nativeDirIdentity `json:"parent"`
}
type volumeParentCustody interface {
	identity() volumeParentIdentity
	current(*podmanServiceRoot, string) error
	close()
}

func (s *kernelSession) close() {
	if s == nil || s.closed {
		return
	}
	s.closed = true
	if s.lifetime != nil {
		s.lifetime.close()
	}
	if s.data != nil {
		s.data.Close()
	}
	if s.parent != nil {
		s.parent.close()
	}
}

func (s *kernelSession) held(ctx context.Context) error {
	if s == nil || s.closed {
		return podmanStageFailure(Err, "native session absent or closed", nil)
	}
	refuse := func(stage string, cause error) error {
		s.close()
		return podmanStageFailure(Err, stage, cause)
	}
	if s.api == nil || s.data == nil || s.lifetime == nil || s.parent == nil {
		return refuse("native session original handles", nil)
	}
	if s.api.identity != s.service {
		return refuse("native session service binding", nil)
	}
	if e := s.api.current(ctx); e != nil {
		return refuse("native session service current", e)
	}
	if kernelNamespaceMapping(s.api.peer.PID) != nil {
		return refuse("native session observer namespace mapping", nil)
	}
	if e := s.parent.current(s.api.provision, s.workspace.Name); e != nil {
		return refuse("retained native session parent custody", e)
	}
	if kernelVolumeCurrent(s.api.provision, s.workspace.Name, s.data) != nil {
		return refuse("retained native session volume custody", nil)
	}
	if e := s.lifetime.current(s.identity); e != nil {
		return refuse("retained native session process custody", e)
	}
	return nil
}

func (s *kernelSession) check(ctx context.Context, paused bool) (kernelMeasurement, error) {
	if e := s.held(ctx); e != nil {
		return kernelMeasurement{}, podmanStageFailure(Err, "native session initial custody", e)
	}
	m, e := s.api.kernelCheck(ctx, s.id, s.workspace, &s.identity, paused)
	if e != nil {
		s.close()
		return kernelMeasurement{}, podmanStageFailure(Err, "native session kernel measurement", e)
	}
	if e := s.held(ctx); e != nil {
		s.close()
		return kernelMeasurement{}, podmanStageFailure(Err, "native session final custody", e)
	}
	return m, nil
}
