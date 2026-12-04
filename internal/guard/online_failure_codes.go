package guard

import "errors"

// OnlineFailureCodes exposes only existing closed diagnostic codes. It grants
// no execution, result, cleanup or recovery authority and never renders a cause.
func OnlineFailureCodes(err error) (phase, detail string) {
	var refusal *OnlineRefusal
	if !errors.As(err, &refusal) || refusal == nil {
		return "unavailable", "unavailable"
	}
	return closedOnlinePhase(refusal.Phase), closedOnlineDetail(refusal.Detail)
}
