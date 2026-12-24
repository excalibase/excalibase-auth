package pool

import (
	"context"
	"log"

	"github.com/excalibase/auth/internal/migrate"
	"github.com/excalibase/auth/internal/store"
)

// keepUnchanged keeps the open store of a record that did not change, unless
// the database under it lost its sign-in tables: a restore in place can put
// back an older database, and the announcement of it may never arrive. The
// project is then opened anew, which migrates it.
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
			// Not knowing is no reason to drop the store; the next request asks again.
			return existing, true
		}
		// A half-finished migration waits for a person.
		if !dirty && version < latest {
			log.Printf("WARN: the sign-in tables of %s are at version %d of %d; opening it anew", projectID, version, latest)
			return nil, false
		}
	}
	return m.refreshUnchanged(projectID, fingerprint)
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
