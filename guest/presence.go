package visor

import (
	"sync"
	"time"
)

type hostPresence struct {
	mu        sync.Mutex
	watched   bool
	connected bool
	since     time.Time
}

var linkHost = &hostPresence{}

func (presence *hostPresence) arrived() {
	presence.mu.Lock()
	defer presence.mu.Unlock()
	presence.watched = true
	presence.connected = true
	presence.since = time.Now()
}

func (presence *hostPresence) left() {
	presence.mu.Lock()
	defer presence.mu.Unlock()
	presence.watched = true
	presence.connected = false
}

func (presence *hostPresence) holdLeft(hold time.Duration) time.Duration {
	presence.mu.Lock()
	defer presence.mu.Unlock()
	if !presence.watched {
		return 0
	}
	if !presence.connected {
		return hold
	}
	return max(0, hold-time.Since(presence.since))
}
