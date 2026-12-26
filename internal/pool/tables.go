package pool

import (
	"context"
	"log"
	"time"

	"github.com/excalibase/auth/internal/migrate"
	"github.com/excalibase/auth/internal/store"
)

// keepUnchanged keeps the open store of a record that did not change, unless
// the database under it lost its sign-in tables: a restore in place can put
// back an older database, and the announcement of it may never arrive. The
// project is then opened anew, which migrates it. So is a MySQL project whose
// migration stopped halfway.
func (m *Manager) keepUnchanged(ctx context.Context, projectID string, record credentialRecord) (store.Store, bool) {
	fingerprint := record.fingerprint()
	existing, ok := m.unchanged(projectID, fingerprint)
	if !ok {
		return nil, false
	}
	latest, migrates := m.latestVersion(record.Engine)
	if migrates {
		ctx, cancel := context.WithTimeout(ctx, pingTimeout)
		defer cancel()
		version, dirty, err := existing.SchemaVersion(ctx)
		if err != nil {
			// Not knowing is no reason to drop the store.
			log.Printf("WARN: the version of the sign-in tables of %s could not be read: %v", projectID, err)
			return m.askAgainSoon(projectID, fingerprint)
		}
		if dirty && record.Engine == engineMySQL {
			// Opening it anew repairs it. The store counts as fresh meanwhile:
			// one attempt per cache time, and no other request waits for it.
			m.refreshUnchanged(projectID, fingerprint)
			return nil, false
		}
		// A half-finished Postgres migration waits for a person.
		if dirty {
			countDirty(projectID, version)
		}
		if !dirty && version < latest {
			log.Printf("WARN: the sign-in tables of %s are at version %d of %d; opening it anew", projectID, version, latest)
			return nil, false
		}
	}
	return m.refreshUnchanged(projectID, fingerprint)
}

// tablesRetry is how long after a failed version read the next one waits.
const tablesRetry = 5 * time.Second

// askAgainSoon keeps the store, when it is still held, and lets it age out in tablesRetry.
func (m *Manager) askAgainSoon(projectID, fingerprint string) (store.Store, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.pools[projectID]
	if !ok || existing.store == nil || existing.fingerprint != fingerprint {
		return nil, false
	}
	existing.createdAt = m.now().Add(tablesRetry - m.ttl)
	return existing.store, true
}

// latestVersion is what the engine's migrations reach, and whether this
// manager runs them at all.
func (m *Manager) latestVersion(engine string) (uint, bool) {
	if engine == engineMySQL {
		return migrate.LatestMySQL(), m.mysqlMigrator != nil
	}
	return migrate.LatestPostgres(), m.migrator != nil
}

func (m *Manager) unchanged(projectID, fingerprint string) (store.Store, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	existing, ok := m.pools[projectID]
	if !ok || existing.store == nil || existing.fingerprint != fingerprint {
		return nil, false
	}
	return existing.store, true
}
