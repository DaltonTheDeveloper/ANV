package guard

import "errors"

// A closed failure code is only a sampled failed predicate. It never grants
// execution, terminal status, cleanup, resource absence or recovery authority.
var applicationFailureStages = []string{
	"unavailable", "guard-entry", "bootstrap-request", "state-root", "docker-config", "native-session", "image-policy", "image-inspect-read", "image-shape", "begin-journal", "create-arguments", "container-create", "container-id", "created-inspect-read", "created-inspect-policy", "created-journal", "created-daemon-current", "input-pipe", "output-pipe", "stderr-pipe", "start-client", "copied-pipe-close", "bootstrap-request-write", "bootstrap-ready-frame", "bootstrap-ready-binding", "capture-inspect", "capture-daemon-current", "capture-init-root", "capture-init-birth", "capture-init-pidfd", "capture-cgroup-path", "capture-cgroup-root", "capture-cgroup-root-stamp", "capture-cgroup-root-mount", "capture-domain-root", "capture-domain-file", "capture-domain-stamp", "capture-domain-mount", "capture-namespaces", "current-admission", "current-daemon", "current-init", "current-namespaces", "current-quotas", "current-domain", "current-context", "current-final-daemon", "ready-journal", "selected-admission", "selected-write", "selected-close", "outcome-frame", "outcome-binding", "outcome-eof", "stderr-join", "terminal-current", "terminal-inspect", "terminal-actor", "retirement-init", "retirement-root", "retirement-domain", "retirement-removed", "retirement-path", "retirement-identity", "terminal-journal", "container-remove", "container-remove-ack", "inventory-read", "inventory-shape", "cleanup-current", "cleanup-close", "final-context", "close-pipes", "close-native", "close-state", "inspect-base", "inspect-attach", "inspect-status", "inspect-code", "inspect-schema", "inspect-policy", "inspect-pid",
}

func closedApplicationFailure(stage string) string {
	for _, s := range applicationFailureStages {
		if s == stage {
			return s
		}
	}
	return "unavailable"
}

type applicationFailure struct{ stage string }

func (e *applicationFailure) Error() string { return Err.Error() }
func (e *applicationFailure) Unwrap() error { return Err }
func applicationFailureAt(stage string, cause error) error {
	if lower := ApplicationFailureCode(cause); lower != "unavailable" {
		stage = lower
	}
	return &applicationFailure{closedApplicationFailure(stage)}
}
func ApplicationFailureCode(err error) string {
	var f *applicationFailure
	if !errors.As(err, &f) || f == nil {
		return "unavailable"
	}
	return closedApplicationFailure(f.stage)
}

func ApplicationFailureCodeValid(stage string) bool { return closedApplicationFailure(stage) == stage }

func ApplicationSessionFailureCode(session ApplicationSession) string {
	if v, ok := session.(interface{ applicationFailureCode() string }); ok {
		return closedApplicationFailure(v.applicationFailureCode())
	}
	return "unavailable"
}
