package security

import (
	"sync"
	"time"
)

// LoginRateLimiter enforces per-IP and global sliding-window brute-force limits.
type LoginRateLimiter struct {
	mu           sync.Mutex
	window       time.Duration
	maxPerIP     int
	maxGlobal    int
	ipAttempts   map[string][]time.Time
	globalEvents []time.Time
	nowFn        func() time.Time
}

// NewLoginRateLimiter creates a limiter allowing maxPerIP failures per IP and maxGlobal globally per window.
func NewLoginRateLimiter(window time.Duration, maxPerIP, maxGlobal int) *LoginRateLimiter {
	return &LoginRateLimiter{
		window:     window,
		maxPerIP:   maxPerIP,
		maxGlobal:  maxGlobal,
		ipAttempts: make(map[string][]time.Time),
		nowFn:      time.Now,
	}
}

// Allow checks if a login attempt from ip is currently permitted.
func (l *LoginRateLimiter) Allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.nowFn()
	cutoff := now.Add(-l.window)

	l.globalEvents = pruneBefore(l.globalEvents, cutoff)
	if len(l.globalEvents) >= l.maxGlobal {
		return false
	}

	events := pruneBefore(l.ipAttempts[ip], cutoff)
	if len(events) == 0 {
		delete(l.ipAttempts, ip)
	} else {
		l.ipAttempts[ip] = events
	}
	return len(events) < l.maxPerIP
}

// RecordFailure records a failed login attempt for ip.
func (l *LoginRateLimiter) RecordFailure(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.nowFn()
	cutoff := now.Add(-l.window)

	l.globalEvents = append(pruneBefore(l.globalEvents, cutoff), now)
	l.ipAttempts[ip] = append(pruneBefore(l.ipAttempts[ip], cutoff), now)

	// Cap map size against distributed IP spraying
	if len(l.ipAttempts) > 1024 {
		for k, v := range l.ipAttempts {
			pruned := pruneBefore(v, cutoff)
			if len(pruned) == 0 {
				delete(l.ipAttempts, k)
			} else {
				l.ipAttempts[k] = pruned
			}
		}
	}
}

// ResetIP clears failure history for ip upon successful login.
func (l *LoginRateLimiter) ResetIP(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.ipAttempts, ip)
}

func pruneBefore(ts []time.Time, cutoff time.Time) []time.Time {
	if len(ts) == 0 {
		return nil
	}
	idx := 0
	for idx < len(ts) && ts[idx].Before(cutoff) {
		idx++
	}
	if idx == 0 {
		return ts
	}
	if idx >= len(ts) {
		return nil
	}
	out := make([]time.Time, len(ts)-idx)
	copy(out, ts[idx:])
	return out
}
