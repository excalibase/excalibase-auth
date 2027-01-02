// Package projectstate reads what provisioning says of a project that is down.
// Its 404 of such a project carries headers (EXC-1296): the project is there,
// so its users are told "unavailable" rather than "not found".
package projectstate

import "net/http"

const (
	stateHeader = "X-Excalibase-Project-State"
	keyHeader   = "X-Excalibase-Project-Key"
	orgHeader   = "X-Excalibase-Project-Org"

	restoring   = "restoring"
	unavailable = "unavailable"
	paused      = "paused"

	restoringRetrySeconds = 30
)

// What a down project's users are told.
const (
	RestoringMessage   = "the project is being restored, try again shortly"
	UnavailableMessage = "the project is unavailable"
	PausedMessage      = "the project is paused"
)

// Down is a project provisioning marked as down.
type Down struct {
	state string
	// Key and Org are the project's internal key and org, when provisioning named them.
	Key, Org string
}

func (d *Down) Error() string { return "project is down: " + d.state }

// Message is what to tell the project's users.
func (d *Down) Message() string {
	switch d.state {
	case restoring:
		return RestoringMessage
	case paused:
		return PausedMessage
	}
	return UnavailableMessage
}

// RetrySeconds is how long to tell a caller to wait for the answer of message;
// 0 where nothing is promised.
func RetrySeconds(message string) int {
	if message == RestoringMessage {
		return restoringRetrySeconds
	}
	return 0
}

// From reads the mark on a provisioning answer; false for an unmarked one.
func From(response *http.Response) (*Down, bool) {
	// The vault's answer for the database login of a paused project.
	if response.StatusCode == http.StatusLocked {
		return &Down{state: paused}, true
	}
	state := response.Header.Get(stateHeader)
	if response.StatusCode != http.StatusNotFound || state != restoring && state != unavailable {
		return nil, false
	}
	return &Down{state: state, Key: response.Header.Get(keyHeader), Org: response.Header.Get(orgHeader)}, true
}
