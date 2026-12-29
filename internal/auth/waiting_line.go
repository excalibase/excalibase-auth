package auth

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The waiting line for password hashing (EXC-1419). The platform and the auth
// service carry the same file; change both together.

const (
	// lineWait is the longest a person waits for a turn. It has to fit inside
	// every time limit in front of the server.
	lineWait = 10 * time.Second
	// checksPerProcessor is how many right passwords a whole processor checks
	// within lineWait, at 20 ms each. A caller is one place whatever its check
	// costs; on the platform a refused password or a former hash costs about
	// 100 ms, so a line full of those is served in part and the rest is told to
	// come back after lineWait.
	checksPerProcessor = 500
	// maxPerAddress is the most places one address may hold, and never more than
	// four fifths of a short line, so others still find room.
	maxPerAddress = 200
)

// ErrNoTurn is a refusal: the line is full, or the turn did not come in time.
var ErrNoTurn = errors.New("too many password checks in flight")

// Line lets `places` checks run at once and holds the others until their turn.
// Addresses take turns, so one that sends many cannot keep the others out.
type Line struct {
	wait                     time.Duration
	places, holds, perHolder int

	mu      sync.Mutex
	free    int
	waiting int
	queues  map[string][]*waiter
	// turns are the addresses with someone waiting, the next one first.
	turns   []string
	stopped bool
}

type waiter struct {
	address string
	// answer gets true with a place, false when the line stops. One value only.
	answer chan bool
}

// NewLine holds at most `holds` waiting callers. With no places it refuses all.
func NewLine(places, holds int, wait time.Duration) *Line {
	return &Line{
		wait: wait, places: places, free: places, holds: holds,
		perHolder: max(min(maxPerAddress, holds*4/5), 1),
		queues:    map[string][]*waiter{},
	}
}

// LineCapacity is how many may wait: what the processors hashing can use serve
// within lineWait, at least one.
func LineCapacity(places int, processors float64) int {
	if places < 1 {
		return 0
	}
	return max(int(min(processors, float64(places))*checksPerProcessor), 1)
}

// Waiting is how many callers wait for a turn.
func (l *Line) Waiting() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.waiting
}

// Enter returns once the caller has a place, with what gives it back. It refuses
// at once when the line or the address's share is full, after the wait when no
// turn came, and as soon as ctx ends: whoever goes away leaves the line.
func (l *Line) Enter(ctx context.Context, address string) (func(), error) {
	if ctx.Err() != nil {
		return nil, gone(ctx)
	}
	w, err := l.join(address)
	if err != nil {
		return nil, err
	}
	if w == nil {
		return l.release, nil
	}
	timer := time.NewTimer(l.wait)
	defer timer.Stop()
	select {
	case served := <-w.answer:
		return l.take(ctx, served)
	case <-ctx.Done():
	case <-timer.C:
	}
	// A place may have been handed over in the same moment; it is taken then,
	// and take passes it on if the caller has gone.
	if !l.leave(w) {
		return l.take(ctx, <-w.answer)
	}
	if ctx.Err() != nil {
		return nil, gone(ctx)
	}
	return nil, ErrNoTurn
}

// gone is a refusal for a caller who is no longer there.
func gone(ctx context.Context) error { return fmt.Errorf("%w: %w", ErrNoTurn, ctx.Err()) }

func (l *Line) take(ctx context.Context, served bool) (func(), error) {
	switch {
	case !served:
		return nil, ErrNoTurn
	case ctx.Err() != nil:
		l.release()
		return nil, gone(ctx)
	}
	return l.release, nil
}

// join takes a free place (no waiter) or a spot in the address's queue.
func (l *Line) join(address string) (*waiter, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.free > 0 && l.waiting == 0 {
		l.free--
		return nil, nil
	}
	queue := l.queues[address]
	if l.places < 1 || l.stopped || l.waiting >= l.holds || len(queue) >= l.perHolder {
		return nil, ErrNoTurn
	}
	w := &waiter{address: address, answer: make(chan bool, 1)}
	if len(queue) == 0 {
		l.turns = append(l.turns, address)
	}
	l.queues[address] = append(queue, w)
	l.waiting++
	return w, nil
}

// leave takes w out of the line; false when it was already answered.
func (l *Line) leave(w *waiter) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	at := slices.Index(l.queues[w.address], w)
	if at < 0 {
		return false
	}
	l.queues[w.address] = slices.Delete(l.queues[w.address], at, at+1)
	l.waiting--
	if len(l.queues[w.address]) == 0 {
		delete(l.queues, w.address)
		turn := slices.Index(l.turns, w.address)
		l.turns = slices.Delete(l.turns, turn, turn+1)
	}
	return true
}

// release hands the place to the next address's first waiter, or frees it.
func (l *Line) release() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.waiting == 0 {
		l.free++
		return
	}
	address := l.turns[0]
	l.turns = slices.Delete(l.turns, 0, 1)
	next := l.queues[address][0]
	if rest := slices.Delete(l.queues[address], 0, 1); len(rest) > 0 {
		l.queues[address] = rest
		l.turns = append(l.turns, address)
	} else {
		delete(l.queues, address)
	}
	l.waiting--
	next.answer <- true
}

// TryEnter takes a place only if one is free and nobody waits, for work that can
// just as well be done another time.
func (l *Line) TryEnter() (func(), bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.free == 0 || l.waiting > 0 {
		return nil, false
	}
	l.free--
	return l.release, true
}

// StopWaiting refuses everyone waiting and lets nobody else wait, so a server
// that is stopping answers them instead of cutting them off.
func (l *Line) StopWaiting() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stopped = true
	for _, queue := range l.queues {
		for _, w := range queue {
			w.answer <- false
		}
	}
	clear(l.queues)
	l.turns, l.waiting = nil, 0
}

// ProcessorShare is the container's CPU limit in processors, or the machine's
// count when it has none.
func ProcessorShare() float64 { return processorShare("/sys/fs/cgroup") }

func processorShare(root string) float64 {
	read := func(name string) []string {
		raw, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			return nil
		}
		return strings.Fields(string(raw))
	}
	limit := read("cpu.max") // cgroup v2: "quota period"
	if len(limit) != 2 {     // v1 has a file for each
		limit = append(read("cpu/cpu.cfs_quota_us"), read("cpu/cpu.cfs_period_us")...)
	}
	if len(limit) == 2 {
		quota, quotaErr := strconv.ParseFloat(limit[0], 64)
		period, periodErr := strconv.ParseFloat(limit[1], 64)
		if quotaErr == nil && periodErr == nil && quota > 0 && period > 0 {
			return quota / period
		}
	}
	return float64(runtime.NumCPU())
}
