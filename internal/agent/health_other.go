//go:build !linux

package agent

import (
	"time"

	"kvn/internal/agentapi"
)

// readHealth is only implemented on Linux, where the agent runs; other
// platforms (developer machines running tests) report the time only.
func readHealth() agentapi.Health {
	return agentapi.Health{Time: time.Now().UTC()}
}
