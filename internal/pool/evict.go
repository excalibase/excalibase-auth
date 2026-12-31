package pool

import (
	"errors"
	"log"
	"time"
)

// maxEvictedReads bounds how often a store is read again because the project
// was evicted while its credentials were being fetched.
const maxEvictedReads = 3

var errEvictedWhileReading = errors.New("project evicted while its credentials were read")

func (m *Manager) evictionCount() uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.evictions
}

// Evict forgets everything held for a project: its info, and its store, which
// is closed. The next request asks provisioning again, so a project whose
// owner was suspended is refused at once instead of when the cached copy ages
// out (EXC-845).
func (m *Manager) Evict(projectID string) {
	m.mu.Lock()
	m.evictions++
	old, held := m.pools[projectID]
	delete(m.pools, projectID)
	delete(m.infos, projectID)
	delete(m.misses, projectID)
	m.mu.Unlock()
	if held && old.store != nil {
		// Close waits for borrowed connections, so it must not hold up the caller.
		go old.store.Close()
		log.Printf("INFO: evicted the store of %s", projectID)
	}
}

// EvictAll forgets every project, for when announcements may have been missed.
func (m *Manager) EvictAll() {
	m.mu.Lock()
	m.evictions++
	held := m.pools
	m.pools = make(map[string]*poolEntry)
	m.infos = make(map[string]*infoEntry)
	m.misses = make(map[string]time.Time)
	m.mu.Unlock()
	for _, entry := range held {
		if entry.store != nil {
			go entry.store.Close()
		}
	}
	log.Printf("INFO: evicted every cached project (%d stores)", len(held))
}
