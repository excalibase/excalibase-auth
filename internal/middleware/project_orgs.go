package middleware

import "context"

// ProjectOrgs tells which org a project belongs to.
type ProjectOrgs interface {
	// OrgSlug returns the project's org. found is false for a project provisioning does not know; an
	// error means the org could not be told right now.
	OrgSlug(ctx context.Context, projectID string) (slug string, found bool, err error)
}
