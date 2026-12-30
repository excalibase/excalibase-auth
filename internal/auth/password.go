package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

// OWASP's argon2id profile (m=19 MiB, t=2, p=1): each hash holds 19 MiB, so
// the number running at once is what bounds the pod's memory.
const (
	argon2Time    = 2
	argon2Memory  = 19 * 1024 // KiB
	argon2Threads = 1
	argon2KeyLen  = 32
	argon2SaltLen = 16

	// HashMemoryBytes is what one hash in flight holds.
	HashMemoryBytes = argon2Memory * 1024

	// DefaultHashSlots fits the smallest shipped memory limit (128Mi); the
	// charts set PASSWORD_HASH_CONCURRENCY to match their own limit.
	DefaultHashSlots = 2
	// DefaultHashWait is the longest a sign-in waits for its turn.
	DefaultHashWait = lineWait

	// Shares of the container hashing may occupy at once.
	hashMemoryPercent = 25
	hashCPUPercent    = 50

	maxStoredKeyLen  = 64
	maxStoredSaltLen = 64

	// maxAccepted* is the cost a stored hash may name: the current profile and
	// no more. Hashes sit in a database the tenant can write and the gate is
	// sized for this memory, so a costlier one is refused unread (EXC-749). No
	// tenant is live, so there is no older profile to keep verifying.
	maxAcceptedMemory  = argon2Memory
	maxAcceptedTime    = argon2Time
	maxAcceptedThreads = argon2Threads
)

// ErrHashBusy means the waiting line was full or no turn came in time.
var ErrHashBusy = ErrNoTurn

type deriveFunc func(password, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte

// Hasher runs argon2id with at most `slots` hashes in flight. The others wait
// their turn in a Line, and get ErrHashBusy when it is full or too slow.
type Hasher struct {
	line   *Line
	derive deriveFunc
}

// Slots is how many hashes may run at once.
func (h *Hasher) Slots() int { return h.line.places }

// StopWaiting refuses everyone waiting for a turn, for a server that is stopping.
func (h *Hasher) StopWaiting() { h.line.StopWaiting() }

// NewHasher panics on fewer than one slot: that is a wiring mistake.
func NewHasher(slots int, wait time.Duration) *Hasher {
	if slots < 1 {
		panic(fmt.Sprintf("auth: password hash slots must be at least 1, got %d", slots))
	}
	return &Hasher{line: NewLine(slots, LineCapacity(slots, ProcessorShare()), wait), derive: argon2.IDKey}
}

type addressKey struct{}

// WithAddress names the caller's network, so that addresses take turns.
func WithAddress(ctx context.Context, address string) context.Context {
	return context.WithValue(ctx, addressKey{}, address)
}

// HashSlots sizes the gate as the smaller of a CPU share and a memory share
// (each hash holds HashMemoryBytes), never below one so sign-in always works
// on a small container. Unknown memory (0) leaves the CPU share to decide.
func HashSlots(memoryBytes int64, cpus int) int {
	slots := cpus * hashCPUPercent / 100
	if memoryBytes > 0 {
		byMemory := int(memoryBytes * hashMemoryPercent / 100 / HashMemoryBytes)
		if byMemory < slots || slots < 1 {
			slots = byMemory
		}
	}
	return max(slots, 1)
}

// CheckHashBudget refuses a slot count whose hashes alone would take more
// than half the memory limit; the other half is the rest of the process and
// the garbage collector's headroom. A limit of 0 means none is known.
func CheckHashBudget(slots int, limitBytes int64) error {
	if limitBytes <= 0 {
		return nil
	}
	need := int64(slots) * HashMemoryBytes
	if need > limitBytes/2 {
		return fmt.Errorf("%d concurrent password hashes need %d MiB, more than half the %d MiB memory limit",
			slots, need>>20, limitBytes>>20)
	}
	return nil
}

func (h *Hasher) acquire(ctx context.Context) (func(), error) {
	address, _ := ctx.Value(addressKey{}).(string)
	return h.line.Enter(ctx, address)
}

// Hash returns an argon2id encoding of password.
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	salt := make([]byte, argon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	release, err := h.acquire(ctx)
	if err != nil {
		return "", err
	}
	defer release()
	key := h.derive([]byte(password), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argon2Memory, argon2Time, argon2Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// Check reports whether password matches encoded. A hash that is malformed or
// asks for more than our own parameters is refused without being computed:
// stored hashes sit in a database the tenant can write. Every refusal still
// takes one turn and one run of our own parameters, so its time does not tell
// whether there is an account. The error is only ErrHashBusy, which also holds
// the context's when the caller has gone.
func (h *Hasher) Check(ctx context.Context, password, encoded string) (bool, error) {
	stored, readable := parseArgon2id(encoded)
	release, err := h.acquire(ctx)
	if err != nil {
		return false, err
	}
	defer release()
	if readable {
		key := h.derive([]byte(password), stored.salt, stored.time, stored.memory, stored.threads, uint32(len(stored.key)))
		if subtle.ConstantTimeCompare(key, stored.key) == 1 {
			return true, nil
		}
		if stored.atOurCost() {
			return false, nil
		}
	}
	h.derive([]byte(password), make([]byte, argon2SaltLen), argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	return false, nil
}

type storedHash struct {
	memory, time uint32
	threads      uint8
	salt, key    []byte
}

func parseArgon2id(encoded string) (storedHash, bool) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return storedHash{}, false
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return storedHash{}, false
	}
	var s storedHash
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &s.memory, &s.time, &s.threads); err != nil {
		return storedHash{}, false
	}
	if !withinOurCost(s) || len(parts[4]) > maxStoredSaltLen*2 || len(parts[5]) > maxStoredKeyLen*2 {
		return storedHash{}, false
	}
	var err error
	if s.salt, err = base64.RawStdEncoding.DecodeString(parts[4]); err != nil {
		return storedHash{}, false
	}
	if s.key, err = base64.RawStdEncoding.DecodeString(parts[5]); err != nil || len(s.key) == 0 || len(s.key) > maxStoredKeyLen {
		return storedHash{}, false
	}
	return s, true
}

func (s storedHash) atOurCost() bool {
	return s.memory == argon2Memory && s.time == argon2Time && s.threads == argon2Threads
}

func withinOurCost(s storedHash) bool {
	return s.memory >= 1 && s.memory <= maxAcceptedMemory &&
		s.time >= 1 && s.time <= maxAcceptedTime &&
		s.threads >= 1 && s.threads <= maxAcceptedThreads
}
