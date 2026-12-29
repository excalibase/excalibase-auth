package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"testing"
	"time"
)

type hashCost struct {
	memory, passes uint32
	threads        uint8
}

var ownCost = hashCost{19 * 1024, 2, 1}

// countRuns is a hasher of one place that records what each argon2 run cost.
func countRuns() (*Hasher, *[]hashCost) {
	h, runs := NewHasher(1, 10*time.Millisecond), &[]hashCost{}
	derive := h.derive
	h.derive = func(password, salt []byte, passes, memory uint32, threads uint8, keyLen uint32) []byte {
		*runs = append(*runs, hashCost{memory, passes, threads})
		return derive(password, salt, passes, memory, threads, keyLen)
	}
	return h, runs
}

// refusedHashes is every kind of stored hash a refused check can meet. The
// marker stands for a password nobody proved; 64 MiB is what an earlier release
// wrote.
func refusedHashes() map[string]string {
	zero := base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	named := func(params string) string { return "$argon2id$v=19$" + params + "$c2l4dGVlbi1ieXRlLXNsdA$" + zero }
	return map[string]string{
		"current":      named("m=19456,t=2,p=1"),
		"old 64 MiB":   named("m=65536,t=3,p=4"),
		"too costly":   named("m=4194304,t=2,p=1"),
		"empty":        "",
		"marker":       "!reset-required",
		"not argon2id": "$2a$10$IevCHEIm2tE4uQg50oah3eZsCPQ0qsaHOrchTH1uMLn9/cMFwlt52",
		"cut off":      "$argon2id$v=19$m=19456,t=2,p=1",
		"bad salt":     "$argon2id$v=19$m=19456,t=2,p=1$!!$" + zero,
		"bad key":      "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$!!",
	}
}

// A refusal costs one run of today's parameters whatever is stored, so its
// answer time does not tell whether there is an account. The stored cost is
// never computed when it is above ours.
func TestARefusedCheckDoesTheSameWorkForEveryStoredHash(t *testing.T) {
	for name, stored := range refusedHashes() {
		t.Run(name, func(t *testing.T) {
			h, runs := countRuns()
			ok, err := h.Check(context.Background(), "wrong", stored)
			if ok || err != nil || !slices.Equal(*runs, []hashCost{ownCost}) {
				t.Fatalf("ok=%v err=%v runs=%+v, want one run of our cost", ok, err, *runs)
			}
		})
	}
}

// A cheaper stored hash is computed, and then the run of our cost on top.
func TestARefusedCheaperHashStillSpendsOurCost(t *testing.T) {
	h, runs := countRuns()
	stored, err := h.hashWithParams(context.Background(), "right", 1, 1024, 1)
	if err != nil {
		t.Fatal(err)
	}
	*runs = nil
	if ok, _ := h.Check(context.Background(), "wrong", stored); ok || !slices.Equal(*runs, []hashCost{{1024, 1, 1}, ownCost}) {
		t.Fatalf("runs=%+v", *runs)
	}
	*runs = nil
	if ok, _ := h.Check(context.Background(), "right", stored); !ok || len(*runs) != 1 {
		t.Fatalf("a right password costs its own run only: %+v", *runs)
	}
}

// A full line refuses every stored hash alike, without any work.
func TestAFullLineRefusesEveryStoredHashAlike(t *testing.T) {
	h, runs := countRuns()
	release, err := h.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	for name, stored := range refusedHashes() {
		if ok, err := h.Check(context.Background(), "wrong", stored); ok || !errors.Is(err, ErrHashBusy) || len(*runs) != 0 {
			t.Errorf("%s: ok=%v err=%v runs=%+v", name, ok, err, *runs)
		}
	}
}
