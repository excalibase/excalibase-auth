package handler

import (
	"context"
	"sync/atomic"
	"time"
)

// drainPoll is how often a shutdown looks for mail still being sent.
const drainPoll = 10 * time.Millisecond

// mailInFlight counts the mails being sent after their request was answered.
type mailInFlight struct{ pending atomic.Int64 }

func (m *mailInFlight) send(send func()) {
	m.pending.Add(1)
	go func() {
		defer m.pending.Add(-1)
		send()
	}()
}

// DrainMail waits, until ctx ends, for the mail still being sent and returns
// how many were not.
func (h *AuthHandler) DrainMail(ctx context.Context) int {
	tick := time.NewTicker(drainPoll)
	defer tick.Stop()
	for h.mail.pending.Load() > 0 {
		select {
		case <-ctx.Done():
			return int(h.mail.pending.Load())
		case <-tick.C:
		}
	}
	return 0
}
