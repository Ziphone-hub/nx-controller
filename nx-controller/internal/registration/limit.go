package registration

import (
	"net/netip"
	"sync"
	"time"
)

const (
	sourceBurst  = 1200
	sourceRefill = 30 // requests per second
	totalBurst   = 4096
	totalRefill  = 128
	maxSources   = 2048
	sourceIdle   = 10 * time.Minute
)

type bucket struct {
	tokens    float64
	timestamp time.Time
}

func (b *bucket) refill(now time.Time, maximum, perSecond float64) {
	if b.timestamp.IsZero() {
		b.tokens = maximum
	} else {
		b.tokens = min(maximum, b.tokens+max(0, now.Sub(b.timestamp).Seconds())*perSecond)
	}
	b.timestamp = now
}

type limiter struct {
	mu          sync.Mutex
	total       bucket
	sources     map[netip.Addr]bucket
	nextCleanup time.Time
}

func (l *limiter) allow(remote string, now time.Time) bool {
	return l.allowRate(remote, now, sourceBurst, sourceRefill, totalBurst, totalRefill)
}

func (l *limiter) allowRate(remote string, now time.Time, perSourceBurst, perSourceRefill, allBurst, allRefill float64) bool {
	peer, err := netip.ParseAddrPort(remote)
	if err != nil {
		return false
	}
	ip := peer.Addr().Unmap().WithZone("")
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total.refill(now, allBurst, allRefill)
	if l.total.tokens < 1 {
		return false
	}
	if l.sources == nil {
		l.sources = make(map[netip.Addr]bucket)
	}
	if !now.Before(l.nextCleanup) {
		for addr, bucket := range l.sources {
			if now.Sub(bucket.timestamp) >= sourceIdle {
				delete(l.sources, addr)
			}
		}
		l.nextCleanup = now.Add(time.Minute)
	}
	individual, known := l.sources[ip]
	if !known && len(l.sources) >= maxSources {
		return false
	}
	individual.refill(now, perSourceBurst, perSourceRefill)
	allowed := individual.tokens >= 1
	if allowed {
		individual.tokens--
		l.total.tokens--
	}
	l.sources[ip] = individual
	return allowed
}
