package main

import (
	"time"

	"github.com/excalibase/auth/internal/cors"
	"github.com/excalibase/auth/internal/policychange"
	"github.com/excalibase/auth/internal/pool"
)

// projectCacheTTL is how long a project's info and database credentials are
// trusted. A suspension is announced on the bus and evicts at once; this is the
// fallback for an announcement that never arrived. Credentials read again with
// no change keep their open pool, so the short TTL costs one control-plane read.
const projectCacheTTL = time.Minute

// startPolicyChanges makes the pool manager and the CORS provider forget a
// project when the control plane announces a change to it (EXC-845). Without a
// bus address it returns a nil subscriber and the TTL alone bounds the staleness.
func startPolicyChanges(natsURL string, pools *pool.Manager, origins *cors.ProvisioningProvider) (*policychange.Subscriber, error) {
	return policychange.Start(natsURL, []policychange.Evictor{pools, origins})
}
