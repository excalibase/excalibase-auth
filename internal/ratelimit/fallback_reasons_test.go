package ratelimit

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"
)

// refusingBudget is a shared budget whose every call answers err.
type refusingBudget struct{ err error }

func (b refusingBudget) Allow(context.Context, string) (Decision, error) { return Decision{}, b.err }
func (b refusingBudget) Exhausted(context.Context, string) (Decision, error) {
	return Decision{}, b.err
}
func (b refusingBudget) Refund(context.Context, string, Decision) error { return b.err }
func (b refusingBudget) Reset(context.Context, string) error            { return b.err }
func (b refusingBudget) Reserve(context.Context, string) (Admission, error) {
	return Admission{}, b.err
}

func fallbackOver(err error, states *[]bool, reasons *[]string) Budget {
	shared := func(string, int, time.Duration) Budget { return refusingBudget{err} }
	return NewFallback(shared, MemoryFactory(), FallbackHooks{
		Logf:  func(string, ...any) {},
		State: func(down bool) { *states = append(*states, down) },
		Local: func(reason string) { *reasons = append(*reasons, reason) },
	}).Budget("auth.login_failures", 1, time.Hour)
}

func TestFallbackAnswersForThisReplicaWithoutCallingTheStoreDown(t *testing.T) {
	for reason, cause := range map[string]error{ReasonPoolBusy: ErrStoreBusy, ReasonRequestTime: ErrOutOfTime} {
		var states []bool
		var reasons []string
		budget := fallbackOver(fmt.Errorf("wrapped: %w", cause), &states, &reasons)
		if !allowed(t, budget) || allowed(t, budget) {
			t.Fatalf("%s: the replica's own limit does not hold", reason)
		}
		if len(states) != 0 {
			t.Fatalf("%s: states %v, want none", reason, states)
		}
		if !slices.Equal(reasons, []string{reason, reason}) {
			t.Fatalf("%s: reasons %v", reason, reasons)
		}
	}
}

// The first call to meet an outage may be the peek.
func TestFallbackAnswersAPeekThatMeetsTheOutage(t *testing.T) {
	var states []bool
	var reasons []string
	budget := fallbackOver(errStoreGone, &states, &reasons)
	peek, err := budget.Exhausted(context.Background(), "k")
	if err != nil || !peek.Allowed {
		t.Fatalf("peek = %+v, %v", peek, err)
	}
	if !slices.Equal(states, []bool{true}) || !slices.Equal(reasons, []string{ReasonStoreDown}) {
		t.Fatalf("states %v reasons %v", states, reasons)
	}
}

// A full pool says nothing about who holds the places: asking again is safe,
// counting alone is not.
func TestFallbackAsksAgainForAPlaceWhenThePoolIsBusy(t *testing.T) {
	var states []bool
	var reasons []string
	budget := fallbackOver(fmt.Errorf("wrapped: %w", ErrStoreBusy), &states, &reasons)
	admission, err := budget.Reserve(context.Background(), "k")
	if err != nil || admission.Check != nil || !admission.Busy || len(states) != 0 || len(reasons) != 0 {
		t.Fatalf("%+v, %v, states %v, reasons %v", admission, err, states, reasons)
	}
}
