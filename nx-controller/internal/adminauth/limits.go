package adminauth

import (
	"net/netip"
	"sync"
	"time"
)

const (
	loginWindow            = time.Minute
	loginAttemptsPerSource = 5
	loginAttemptsTotal     = 30
	maxLoginSources        = 128
	maxConcurrentLogins    = 2
)

type loginWindowState struct {
	until time.Time
	used  int
}

type loginLimiter struct {
	mu      sync.Mutex
	total   loginWindowState
	sources map[netip.Addr]loginWindowState
}

func (l *loginLimiter) allow(source netip.Addr, now time.Time) bool {
	source = source.Unmap().WithZone("")
	l.mu.Lock()
	defer l.mu.Unlock()
	if !now.Before(l.total.until) {
		l.total = loginWindowState{until: now.Add(loginWindow)}
	}
	if l.total.used >= loginAttemptsTotal {
		return false
	}
	window, known := l.sources[source]
	if !known && len(l.sources) >= maxLoginSources {
		for address, previous := range l.sources {
			if !now.Before(previous.until) {
				delete(l.sources, address)
			}
		}
		if len(l.sources) >= maxLoginSources {
			return false
		}
	}
	if !now.Before(window.until) {
		window = loginWindowState{until: now.Add(loginWindow)}
	}
	if window.used >= loginAttemptsPerSource {
		return false
	}
	window.used++
	l.total.used++
	l.sources[source] = window
	return true
}
