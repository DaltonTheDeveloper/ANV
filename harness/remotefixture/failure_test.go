package main

import (
	"bytes"
	"errors"
	"testing"
)

type observationWriter struct {
	owner *failureObserver
	data  []byte
	n     int
	err   error
}

func (w *observationWriter) Write(p []byte) (int, error) {
	if w.owner.seen || w.owner.facts != nil {
		panic("observation preceded original forwarding")
	}
	w.data = append(w.data, p...)
	return w.n, w.err
}

func TestFailureObservationForwardsBeforeClosedFirstChunkOnly(t *testing.T) {
	record := []byte("ANV_REMOTE_WORKER_FAILURE {\"kind\":\"anv-remote-worker-failure-1\",\"stage\":\"result-currentness\",\"guard_phase\":\"unavailable\",\"guard_detail\":\"unavailable\",\"context\":\"active\"}\n")
	for _, first := range [][]byte{record, record[:len(record)/2], []byte("synthetic-private-stderr\n")} {
		original := errors.New("fixed-forward-error")
		writer := &observationWriter{n: 3, err: original}
		observer := &failureObserver{writer: writer}
		writer.owner = observer
		n, err := observer.Write(first)
		if n != 3 || err != original || !bytes.Equal(writer.data, first) || !observer.seen || (observer.facts != nil) != bytes.Equal(first, record) {
			t.Fatal("forwarding or bounded first chunk changed")
		}
		if observer.facts == nil {
			observer.writer = &bytes.Buffer{}
			observer.Write(record)
			if observer.facts != nil {
				t.Fatal("joined/later diagnostic bytes accepted")
			}
		}
	}
	var sink bytes.Buffer
	observer := &failureObserver{writer: &sink}
	if n, err := observer.Write(nil); n != 0 || err != nil || observer.seen {
		t.Fatal("empty write became an observation")
	}
}
