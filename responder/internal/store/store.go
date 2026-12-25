package store

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

type Mode string

const (
	Enforce Mode = "enforce"
	DryRun  Mode = "dry-run"
	Paused  Mode = "paused"
)

func ParseMode(s string) (Mode, error) {
	switch m := Mode(s); m {
	case Enforce, DryRun, Paused:
		return m, nil
	}
	return "", fmt.Errorf("unknown mode %q (enforce, dry-run, paused)", s)
}

// Action is one line of the audit trail (stream bulwark:actions).
type Action struct {
	At         time.Time `json:"at"`
	DecisionID string    `json:"decision_id,omitempty"`
	Type       string    `json:"type"`
	Target     string    `json:"target"`
	TTLSeconds int       `json:"ttl_s,omitempty"`
	Result     string    `json:"result"` // applied, dry_run, skipped, refused, failed
	Detail     string    `json:"detail,omitempty"`
	Actor      string    `json:"actor"` // auto, or who ran the command
}

type State interface {
	Mode(ctx context.Context) (Mode, error)
	SetMode(ctx context.Context, m Mode) error
	PriorBans(ctx context.Context, ip string, since time.Time) (int, error)
	ActiveUntil(ctx context.Context, ip string) (time.Time, bool, error)
	RecordBan(ctx context.Context, ip string, at time.Time, ttl time.Duration) error
	ClearBan(ctx context.Context, ip string) error
	// ActiveBans returns every recorded ban with its expiry, expired ones included.
	ActiveBans(ctx context.Context) (map[string]time.Time, error)
	Audit(ctx context.Context, a Action) error
}

const (
	KeyMode       = "bulwark:responder:mode"
	KeyActiveBans = "bulwark:bans:active" // hash ip -> expiry (RFC 3339)
	keyBanHistory = "bulwark:bans:history:"
	StreamActions = "bulwark:actions"
	historyTTL    = 30 * 24 * time.Hour
)

type Redis struct {
	R           *redis.Client
	DefaultMode Mode
}

func (s *Redis) Mode(ctx context.Context) (Mode, error) {
	v, err := s.R.Get(ctx, KeyMode).Result()
	if err == redis.Nil {
		return s.DefaultMode, nil
	}
	if err != nil {
		return "", err
	}
	return ParseMode(v)
}

func (s *Redis) SetMode(ctx context.Context, m Mode) error {
	return s.R.Set(ctx, KeyMode, string(m), 0).Err()
}

func (s *Redis) PriorBans(ctx context.Context, ip string, since time.Time) (int, error) {
	n, err := s.R.ZCount(ctx, keyBanHistory+ip, fmt.Sprint(since.Unix()), "+inf").Result()
	return int(n), err
}

func (s *Redis) ActiveUntil(ctx context.Context, ip string) (time.Time, bool, error) {
	v, err := s.R.HGet(ctx, KeyActiveBans, ip).Result()
	if err == redis.Nil {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}, false, nil
	}
	return t, true, nil
}

func (s *Redis) RecordBan(ctx context.Context, ip string, at time.Time, ttl time.Duration) error {
	key := keyBanHistory + ip
	pipe := s.R.TxPipeline()
	pipe.ZAdd(ctx, key, redis.Z{Score: float64(at.Unix()), Member: at.UnixNano()})
	pipe.Expire(ctx, key, historyTTL)
	pipe.HSet(ctx, KeyActiveBans, ip, at.Add(ttl).UTC().Format(time.RFC3339))
	_, err := pipe.Exec(ctx)
	return err
}

func (s *Redis) ClearBan(ctx context.Context, ip string) error {
	return s.R.HDel(ctx, KeyActiveBans, ip).Err()
}

func (s *Redis) ActiveBans(ctx context.Context) (map[string]time.Time, error) {
	all, err := s.R.HGetAll(ctx, KeyActiveBans).Result()
	if err != nil {
		return nil, err
	}
	out := make(map[string]time.Time, len(all))
	for ip, v := range all {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			out[ip] = t
		}
	}
	return out, nil
}

func (s *Redis) Audit(ctx context.Context, a Action) error {
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return s.R.XAdd(ctx, &redis.XAddArgs{
		Stream: StreamActions, MaxLen: 100_000, Approx: true,
		Values: map[string]any{"action": string(b)},
	}).Err()
}

// Memory is a State for tests.
type Memory struct {
	mu      sync.Mutex
	M       Mode
	History map[string][]time.Time
	Active  map[string]time.Time
	Actions []Action
	// RecordErr, when set, makes RecordBan fail
	RecordErr error
}

func NewMemory(m Mode) *Memory {
	return &Memory{M: m, History: map[string][]time.Time{}, Active: map[string]time.Time{}}
}

func (s *Memory) Mode(context.Context) (Mode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.M, nil
}

func (s *Memory) SetMode(_ context.Context, m Mode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.M = m
	return nil
}

func (s *Memory) PriorBans(_ context.Context, ip string, since time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, t := range s.History[ip] {
		if !t.Before(since) {
			n++
		}
	}
	return n, nil
}

func (s *Memory) ActiveUntil(_ context.Context, ip string) (time.Time, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.Active[ip]
	return t, ok, nil
}

func (s *Memory) RecordBan(_ context.Context, ip string, at time.Time, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.RecordErr != nil {
		return s.RecordErr
	}
	s.History[ip] = append(s.History[ip], at)
	s.Active[ip] = at.Add(ttl)
	return nil
}

func (s *Memory) ClearBan(_ context.Context, ip string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.Active, ip)
	return nil
}

func (s *Memory) ActiveBans(context.Context) (map[string]time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]time.Time, len(s.Active))
	for ip, t := range s.Active {
		out[ip] = t
	}
	return out, nil
}

func (s *Memory) Audit(_ context.Context, a Action) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Actions = append(s.Actions, a)
	return nil
}
