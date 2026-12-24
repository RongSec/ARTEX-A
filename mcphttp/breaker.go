package mcphttp

import (
	"fmt"
	"math"
	"strings"
	"sync"
	"time"
)

// BreakerConfig controls the per-MCP-server circuit breaker. Enabled=false turns
// the breaker off entirely. Threshold is the number of consecutive transport
// failures that opens the circuit; CooldownSeconds is the base cooldown (a failed
// half-open probe doubles it, capped at 6x). Zero values are replaced with the
// defaults (enabled, 2 failures, 300s).
type BreakerConfig struct {
	Enabled         bool `json:"enabled"`
	Threshold       int  `json:"threshold"`
	CooldownSeconds int  `json:"cooldown_seconds"`
}

// DefaultBreakerConfig returns the default breaker policy.
func DefaultBreakerConfig() BreakerConfig {
	return BreakerConfig{Enabled: true, Threshold: 2, CooldownSeconds: 300}
}

func (c BreakerConfig) normalized() BreakerConfig {
	if c.Threshold <= 0 {
		c.Threshold = 2
	}
	if c.CooldownSeconds <= 0 {
		c.CooldownSeconds = 300
	}
	return c
}

// BreakerStatus is the JSON shape shown in the management UI.
type BreakerStatus struct {
	Enabled           bool       `json:"enabled"`
	State             string     `json:"state"` // disabled | closed | open | half_open
	Threshold         int        `json:"threshold"`
	CooldownSeconds   int        `json:"cooldown_seconds"`
	Failures          int        `json:"failures"`
	Trips             int        `json:"trips"`
	OpenUntil         *time.Time `json:"open_until,omitempty"`
	RetryAfterSeconds int        `json:"retry_after_seconds,omitempty"`
	Probing           bool       `json:"probing,omitempty"`
	LastError         string     `json:"last_error,omitempty"`
	LastFailureAt     *time.Time `json:"last_failure_at,omitempty"`
	LastSuccessAt     *time.Time `json:"last_success_at,omitempty"`
}

type breaker struct {
	server string

	mu            sync.Mutex
	cfg           BreakerConfig
	fails         int
	openUntil     time.Time
	cooldown      time.Duration
	probing       bool
	trips         int
	lastErr       string
	lastFailureAt time.Time
	lastSuccessAt time.Time
}

var breakerRegistry = struct {
	mu sync.Mutex
	m  map[string]*breaker
}{m: map[string]*breaker{}}

func breakerFor(server string) *breaker {
	key := server
	breakerRegistry.mu.Lock()
	defer breakerRegistry.mu.Unlock()
	if b, ok := breakerRegistry.m[key]; ok {
		return b
	}
	b := &breaker{server: key, cfg: DefaultBreakerConfig()}
	breakerRegistry.m[key] = b
	return b
}

// ConfigureBreaker updates the shared breaker policy for an MCP server. Calling
// it repeatedly with the same config is a no-op so polling the UI does not reset
// failure counters. A changed config resets runtime state (fails/open/probing).
func ConfigureBreaker(server string, cfg BreakerConfig) {
	cfg = cfg.normalized()
	b := breakerFor(server)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cfg == cfg {
		return
	}
	b.cfg = cfg
	b.fails = 0
	b.openUntil = time.Time{}
	b.cooldown = 0
	b.probing = false
	b.lastErr = ""
}

// ResetBreaker closes the circuit and clears failure state for a server while
// keeping the configured policy and cumulative trip counter.
func ResetBreaker(server string) {
	b := breakerFor(server)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.fails = 0
	b.openUntil = time.Time{}
	b.cooldown = 0
	b.probing = false
	b.lastErr = ""
}

// BreakerStatusFor returns the current runtime state of one server's breaker.
func BreakerStatusFor(server string) BreakerStatus {
	b := breakerFor(server)
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.snapshotLocked()
}

func (b *breaker) snapshotLocked() BreakerStatus {
	st := BreakerStatus{
		Enabled:         b.cfg.Enabled,
		State:           "closed",
		Threshold:       b.cfg.Threshold,
		CooldownSeconds: b.cfg.CooldownSeconds,
		Failures:        b.fails,
		Trips:           b.trips,
		Probing:         b.probing,
		LastError:       b.lastErr,
	}
	if !b.cfg.Enabled {
		st.State = "disabled"
		st.Probing = false
		return st
	}
	now := time.Now()
	if !b.openUntil.IsZero() {
		if now.Before(b.openUntil) {
			st.State = "open"
			until := b.openUntil
			st.OpenUntil = &until
			remaining := int(math.Ceil(b.openUntil.Sub(now).Seconds()))
			if remaining < 1 {
				remaining = 1
			}
			st.RetryAfterSeconds = remaining
		} else {
			st.State = "half_open"
		}
	}
	if !b.lastFailureAt.IsZero() {
		t := b.lastFailureAt
		st.LastFailureAt = &t
	}
	if !b.lastSuccessAt.IsZero() {
		t := b.lastSuccessAt
		st.LastSuccessAt = &t
	}
	return st
}

func formatBreakerWait(d time.Duration) string {
	secs := int(math.Ceil(d.Seconds()))
	if secs < 1 {
		secs = 1
	}
	if secs < 60 {
		return fmt.Sprintf("%d 秒", secs)
	}
	mins := secs / 60
	rest := secs % 60
	if mins >= 60 {
		h := mins / 60
		m := mins % 60
		if m == 0 {
			return fmt.Sprintf("%d 小时", h)
		}
		return fmt.Sprintf("%d 小时 %d 分钟", h, m)
	}
	if rest == 0 {
		return fmt.Sprintf("%d 分钟", mins)
	}
	return fmt.Sprintf("%d 分 %d 秒", mins, rest)
}

// beforeCall fast-fails while the circuit is open, and lets exactly one request
// through as a half-open probe after the cooldown expires.
func (b *breaker) beforeCall() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.cfg.Enabled || b.openUntil.IsZero() {
		return nil
	}
	now := time.Now()
	if now.Before(b.openUntil) {
		return fmt.Errorf("mcp %s 已熔断：连续 %d 次调用失败，%s 后自动重试", b.server, b.fails, formatBreakerWait(b.openUntil.Sub(now)))
	}
	if b.probing {
		return fmt.Errorf("mcp %s 熔断半开探测中，请稍后重试", b.server)
	}
	b.probing = true
	return nil
}

func (b *breaker) recordSuccess() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.cfg.Enabled {
		return
	}
	b.fails = 0
	b.openUntil = time.Time{}
	b.cooldown = 0
	b.probing = false
	b.lastErr = ""
	b.lastSuccessAt = time.Now()
}

func (b *breaker) recordFailure(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.cfg.Enabled {
		return
	}
	now := time.Now()
	b.fails++
	b.lastFailureAt = now
	if err != nil {
		msg := strings.TrimSpace(err.Error())
		if len(msg) > 240 {
			msg = msg[:240] + "…"
		}
		b.lastErr = msg
	}
	base := time.Duration(b.cfg.CooldownSeconds) * time.Second
	max := base * 6
	if max > 24*time.Hour {
		max = 24 * time.Hour
	}
	if base <= 0 {
		base = 300 * time.Second
		max = 30 * time.Minute
	}
	if b.probing || !b.openUntil.IsZero() {
		// 半开探测失败：冷却翻倍，上限 6x 基础冷却且不超过 24h。
		cooldown := b.cooldown
		if cooldown <= 0 {
			cooldown = base
		} else {
			cooldown *= 2
		}
		if cooldown > max {
			cooldown = max
		}
		b.cooldown = cooldown
		b.openUntil = now.Add(cooldown)
		b.probing = false
		b.trips++
		return
	}
	if b.fails >= b.cfg.Threshold {
		b.cooldown = base
		b.openUntil = now.Add(base)
		b.trips++
	}
}

// abortProbe releases the half-open slot when the caller canceled the request
// (not an upstream failure), so the next call can probe immediately.
func (b *breaker) abortProbe() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.probing {
		b.probing = false
		b.openUntil = time.Now()
	}
}
