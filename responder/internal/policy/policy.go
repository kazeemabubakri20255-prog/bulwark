package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"
)

var (
	ErrInvalid     = errors.New("not a valid IP address")
	ErrAllowlisted = errors.New("on the allowlist")
	ErrPrivate     = errors.New("private address (set LAB_MODE=1 to allow)")
	ErrReserved    = errors.New("loopback, link-local, multicast or unspecified address")
)

type Config struct {
	Allowlist        []netip.Prefix
	AllowPrivate     bool
	Ladder           []time.Duration // ban length for the 1st, 2nd, 3rd+ ban
	LadderWindow     time.Duration   // how far back earlier bans count
	MaxBansPerMinute int
}

func DefaultConfig() Config {
	return Config{
		Ladder:           []time.Duration{time.Hour, 24 * time.Hour, 7 * 24 * time.Hour},
		LadderWindow:     7 * 24 * time.Hour,
		MaxBansPerMinute: 30,
	}
}

type Guard struct {
	cfg Config
	now func() time.Time

	mu     sync.Mutex
	recent []time.Time
}

func NewGuard(cfg Config) *Guard {
	return &Guard{cfg: cfg, now: time.Now}
}

func (g *Guard) Config() Config { return g.cfg }

// CheckTarget decides whether an IP may be banned at all.
func (g *Guard) CheckTarget(s string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%q: %w", s, ErrInvalid)
	}
	ip = ip.Unmap()
	if ip.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("%q: %w", s, ErrInvalid)
	}
	for _, p := range g.cfg.Allowlist {
		if p.Contains(ip) {
			return ip, fmt.Errorf("%s: %w (%s)", ip, ErrAllowlisted, p)
		}
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return ip, fmt.Errorf("%s: %w", ip, ErrReserved)
	}
	if ip.IsPrivate() && !g.cfg.AllowPrivate {
		return ip, fmt.Errorf("%s: %w", ip, ErrPrivate)
	}
	return ip, nil
}

// TTL returns the ban length given how many times the IP was banned recently.
func (g *Guard) TTL(priorBans int) time.Duration {
	if priorBans >= len(g.cfg.Ladder) {
		return g.cfg.Ladder[len(g.cfg.Ladder)-1]
	}
	return g.cfg.Ladder[priorBans]
}

// AllowBan is the circuit breaker: false once MaxBansPerMinute bans happened
// in the last minute. A flood of bans usually means something upstream is
// wrong (a bad rule, a parser bug), not a flood of attackers.
func (g *Guard) AllowBan() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	cutoff := now.Add(-time.Minute)
	keep := g.recent[:0]
	for _, t := range g.recent {
		if t.After(cutoff) {
			keep = append(keep, t)
		}
	}
	g.recent = keep
	if len(g.recent) >= g.cfg.MaxBansPerMinute {
		return false
	}
	g.recent = append(g.recent, now)
	return true
}

func ParsePrefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !strings.Contains(part, "/") {
			ip, err := netip.ParseAddr(part)
			if err != nil {
				return nil, fmt.Errorf("allowlist entry %q: %w", part, err)
			}
			part = netip.PrefixFrom(ip, ip.BitLen()).String()
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("allowlist entry %q: %w", part, err)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func ParseLadder(s string) ([]time.Duration, error) {
	var out []time.Duration
	for _, part := range strings.Split(s, ",") {
		d, err := time.ParseDuration(strings.TrimSpace(part))
		if err != nil {
			return nil, fmt.Errorf("ban ladder %q: %w", s, err)
		}
		if d < time.Second {
			return nil, fmt.Errorf("ban ladder %q: %s is too short", s, d)
		}
		out = append(out, d)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("ban ladder is empty")
	}
	return out, nil
}
