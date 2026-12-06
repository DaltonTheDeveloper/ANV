package ownerterminal

// OutputFilter is the exact continuous owner-display parser, exposed for
// bounded diagnostic controllers. It performs no terminal I/O, mode enrollment,
// query replies or result/cleanup admission. Call Finish at stream EOF; a
// refused or incomplete stream cannot be reused or considered compatible.
// Feed and Finish are serialized by the owning controller.
type OutputFilter struct {
	filter screenFilter
	ended  bool
	final  error
}

func NewOutputFilter() *OutputFilter { return &OutputFilter{} }
func (f *OutputFilter) Feed(p []byte) ([]byte, error) {
	if f == nil || f.ended {
		return nil, Err
	}
	return f.filter.feed(p)
}
func (f *OutputFilter) Finish() error {
	if f == nil {
		return Err
	}
	if !f.ended {
		f.ended = true
		f.final = f.filter.end()
	}
	return f.final
}

// RefusalClass reports only a closed diagnostic name for the first refusal.
// It does not change parsing, grant display admission, or expose token bytes.
// Incomplete output is reported only after Finish has established EOF.
func (f *OutputFilter) RefusalClass() string {
	if f == nil {
		return "absent-filter"
	}
	if f.filter.firstRefusal != "" {
		return f.filter.firstRefusal
	}
	if f.filter.refused {
		return "unknown-refusal"
	}
	if f.ended && f.final != nil {
		return "incomplete-output"
	}
	return "none"
}
