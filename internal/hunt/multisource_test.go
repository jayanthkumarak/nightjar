package hunt

import (
	"context"
	"errors"
	"testing"

	"github.com/jayanthkumarak/nightjar/internal/store"
)

type multiStubSource struct {
	rep    IngestReport
	err    error
	called bool
}

func (s *multiStubSource) Poll(_ context.Context, _ store.Store) (IngestReport, error) {
	s.called = true
	return s.rep, s.err
}

func TestNewMultiSourceMergesReportsAndJoinsErrors(t *testing.T) {
	errA := errors.New("source a failed")
	errB := errors.New("source b failed")
	a := &multiStubSource{
		rep: IngestReport{
			LinesRead: 10, ValidRecords: 8, InvalidLines: 2,
			InsertedEvents: 5, Deduplicated: 1, SkippedFindings: 1,
			TouchedSessions: []string{"s1", "s2"},
		},
		err: errA,
	}
	b := &multiStubSource{
		rep: IngestReport{
			LinesRead: 4, ValidRecords: 4, InvalidLines: 0,
			InsertedEvents: 3, Deduplicated: 2, TamperDetected: true,
			TouchedSessions: []string{"s2", "s3"},
		},
		err: errB,
	}
	c := &multiStubSource{
		rep: IngestReport{
			LinesRead: 1, ValidRecords: 1,
			InsertedEvents: 1, TouchedSessions: []string{"s3", "s4"},
		},
	}

	src := NewMultiSource(a, nil, b, c)
	rep, err := src.Poll(context.Background(), nil)
	if err == nil {
		t.Fatal("expected joined error, got nil")
	}
	if !errors.Is(err, errA) {
		t.Fatalf("joined error missing errA: %v", err)
	}
	if !errors.Is(err, errB) {
		t.Fatalf("joined error missing errB: %v", err)
	}
	if !a.called || !b.called || !c.called {
		t.Fatalf("not all sources ran: a=%v b=%v c=%v", a.called, b.called, c.called)
	}
	if rep.LinesRead != 15 || rep.ValidRecords != 13 || rep.InvalidLines != 2 {
		t.Fatalf("line counts not summed: %+v", rep)
	}
	if rep.InsertedEvents != 9 || rep.Deduplicated != 3 || rep.SkippedFindings != 1 {
		t.Fatalf("event counts not summed: %+v", rep)
	}
	if !rep.TamperDetected {
		t.Fatal("TamperDetected not OR-ed")
	}
	want := []string{"s1", "s2", "s3", "s4"}
	if len(rep.TouchedSessions) != len(want) {
		t.Fatalf("TouchedSessions = %v, want %v", rep.TouchedSessions, want)
	}
	for i, sk := range want {
		if rep.TouchedSessions[i] != sk {
			t.Fatalf("TouchedSessions = %v, want %v", rep.TouchedSessions, want)
		}
	}
}

func TestNewMultiSourceSingleAndEmpty(t *testing.T) {
	only := &multiStubSource{rep: IngestReport{InsertedEvents: 7}}
	if got := NewMultiSource(only); got != IngestSource(only) {
		t.Fatal("single source should be returned directly")
	}
	if got := NewMultiSource(nil, only, nil); got != IngestSource(only) {
		t.Fatal("nil sources should be filtered, single remainder returned directly")
	}
	rep, err := NewMultiSource(only).Poll(context.Background(), nil)
	if err != nil || rep.InsertedEvents != 7 || !only.called {
		t.Fatalf("single source poll = %+v, err=%v", rep, err)
	}

	rep, err = NewMultiSource().Poll(context.Background(), nil)
	if err != nil {
		t.Fatalf("zero sources poll err = %v", err)
	}
	if rep.InsertedEvents != 0 || rep.ValidRecords != 0 || len(rep.TouchedSessions) != 0 || rep.TamperDetected {
		t.Fatalf("zero sources poll = %+v, want empty report", rep)
	}
	rep, err = NewMultiSource(nil, nil).Poll(context.Background(), nil)
	if err != nil || rep.InsertedEvents != 0 || len(rep.TouchedSessions) != 0 {
		t.Fatalf("all-nil sources poll = %+v, err=%v, want empty", rep, err)
	}
}
