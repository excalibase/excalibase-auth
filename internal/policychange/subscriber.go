// Package policychange makes the auth service forget a project the moment the
// control plane says something about it changed (EXC-845). The control plane
// publishes on "policies.{projectId}.changed"; without this subscriber auth kept
// a suspended project's info and database pool for up to an hour.
package policychange

import (
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
)

// subject matches every project's change subject; the project is token 2.
const subject = "policies.*.changed"

// reconnectWait is how long the client waits between attempts to reach the bus.
const reconnectWait = 2 * time.Second

// Evictor holds per-project state that a change invalidates.
type Evictor interface {
	// Evict forgets everything held for one project.
	Evict(projectID string)
	// EvictAll forgets every project, for events that may have been missed.
	EvictAll()
}

// projectToken is what a project id looks like inside a subject.
var projectToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// untouchedKinds are the changes that alter nothing auth holds: permissions,
// function definitions and the database schema. Every other kind, one this
// build does not know included, evicts: dropping too much only costs a read,
// keeping too much keeps a suspended project serving.
var untouchedKinds = map[string]bool{"permission": true, "function": true, "schema": true}

// Subscriber listens for project changes until closed.
type Subscriber struct {
	conn *nats.Conn
}

// Start subscribes to every project's change subject and returns at once, even
// when the bus is down: it connects when it comes up, and then evicts
// everything, since events sent while it was away were missed. A blank url
// means no bus is configured and returns a nil Subscriber.
func Start(url string, evictors []Evictor) (*Subscriber, error) {
	if url == "" {
		return nil, nil
	}
	clearAll := func() {
		log.Printf("INFO: policy-change subscriber connected; evicting every cached project, events may have been missed")
		for _, evictor := range evictors {
			evictor.EvictAll()
		}
	}
	// The first connection clears once, and Start does not return until it has:
	// a clear-out landing later would drop what the first requests cached.
	var first sync.Once
	firstConnection := func(*nats.Conn) { first.Do(clearAll) }
	reconnected := func(*nats.Conn) { clearAll() }
	conn, err := nats.Connect(url,
		nats.Name("excalibase-auth"),
		nats.RetryOnFailedConnect(true),
		nats.MaxReconnects(-1),
		nats.ReconnectWait(reconnectWait),
		nats.ConnectHandler(firstConnection),
		nats.ReconnectHandler(reconnected),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
			log.Printf("WARN: policy-change subscriber disconnected: %v", err)
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("nats connect: %w", err)
	}
	if conn.IsConnected() {
		firstConnection(conn)
	}
	if _, err := conn.Subscribe(subject, func(msg *nats.Msg) { handle(evictors, msg.Subject, msg.Data) }); err != nil {
		conn.Close()
		return nil, fmt.Errorf("nats subscribe %s: %w", subject, err)
	}
	log.Printf("INFO: policy-change subscriber started on %s", subject)
	return &Subscriber{conn: conn}, nil
}

// signingKeysSubject is where the control plane says the token-signing keys changed (EXC-17).
const signingKeysSubject = "signing-keys.changed"

// OnSigningKeysChanged runs trigger on every rotation signal. The trigger must not block: it only wakes the
// key reloader. A nil Subscriber (no bus configured) does nothing, and the reload timer alone keeps the keys.
func (s *Subscriber) OnSigningKeysChanged(trigger func()) error {
	if s == nil {
		return nil
	}
	if _, err := s.conn.Subscribe(signingKeysSubject, func(*nats.Msg) { trigger() }); err != nil {
		return fmt.Errorf("nats subscribe %s: %w", signingKeysSubject, err)
	}
	return nil
}

// Close ends the subscription. A nil Subscriber closes safely.
func (s *Subscriber) Close() {
	if s != nil {
		s.conn.Close()
	}
}

func handle(evictors []Evictor, subject string, payload []byte) {
	projectID, ok := parseProjectID(subject)
	if !ok {
		log.Printf("WARN: ignoring a policy change on a malformed subject")
		return
	}
	if untouchedKinds[kindOf(payload)] {
		return
	}
	log.Printf("INFO: policy change for project %s; evicting what auth holds", projectID)
	for _, evictor := range evictors {
		evictor.Evict(projectID)
	}
}

// kindOf is the event's kind, blank when the payload cannot be read.
func kindOf(payload []byte) string {
	var event struct {
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(payload, &event); err != nil {
		return ""
	}
	return event.Kind
}

func parseProjectID(subject string) (string, bool) {
	tokens := strings.Split(subject, ".")
	if len(tokens) != 3 || tokens[0] != "policies" || tokens[2] != "changed" || !projectToken.MatchString(tokens[1]) {
		return "", false
	}
	return tokens[1], true
}
