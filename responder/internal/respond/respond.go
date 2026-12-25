package respond

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/kazeemabubakri20255-prog/bulwark/responder/internal/firewall"
	"github.com/kazeemabubakri20255-prog/bulwark/responder/internal/notify"
	"github.com/kazeemabubakri20255-prog/bulwark/responder/internal/policy"
	"github.com/kazeemabubakri20255-prog/bulwark/responder/internal/store"
)

type Decision struct {
	DecisionID string `json:"decision_id"`
	RuleID     string `json:"rule_id"`
	RuleName   string `json:"rule_name"`
	KeyField   string `json:"key_field"`
	KeyValue   string `json:"key_value"`
	Score      int    `json:"score"`
	Verdict    string `json:"verdict"`
	Summary    string `json:"summary"`
	// when the attack was last seen; old evidence never leads to a ban
	EvidenceLastSeen string `json:"evidence_last_seen"`
	Actions          []struct {
		Type   string `json:"type"`
		Target string `json:"target"`
	} `json:"actions"`
	Reasons []struct {
		Points int    `json:"points"`
		Reason string `json:"reason"`
	} `json:"reasons"`
}

type Locker interface {
	Lock(ctx context.Context, user string) error
	Unlock(ctx context.Context, user string) error
}

type Alerter interface {
	Notify(ctx context.Context, a notify.Alert) error
}

type Responder struct {
	Guard      *policy.Guard
	Firewall   firewall.Firewall
	State      store.State
	Locker     Locker
	Alerts     Alerter
	SigningKey []byte
	Log        *slog.Logger
	Now        func() time.Time

	// repeat alerts for the same key and verdict are dropped for AlertQuiet,
	// unless the decision did something new (a ban or a lock)
	AlertQuiet time.Duration
	// CommandKey verifies commands sent by the dashboard API
	CommandKey []byte
	// Feedback, when set, records an unblock as a false positive
	Feedback func(ctx context.Context, ip, actor string) error
	// decisions about attacks older than this are recorded but not acted on
	MaxEvidenceAge time.Duration
	mu             sync.Mutex
	lastAlert      map[string]time.Time
}

func Sign(key, payload []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write(payload)
	return hex.EncodeToString(m.Sum(nil))
}

func (r *Responder) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Handle carries out one scored decision and returns what was done.
func (r *Responder) Handle(ctx context.Context, payload, sig string) []store.Action {
	if len(r.SigningKey) > 0 {
		want := Sign(r.SigningKey, []byte(payload))
		if !hmac.Equal([]byte(want), []byte(sig)) {
			return r.record(ctx, store.Action{Type: "decision", Result: "refused", Detail: "bad or missing signature"})
		}
	}
	var d Decision
	if err := json.Unmarshal([]byte(payload), &d); err != nil {
		return r.record(ctx, store.Action{Type: "decision", Result: "refused", Detail: "unreadable decision: " + err.Error()})
	}
	mode, err := r.State.Mode(ctx)
	if err != nil {
		r.Log.Error("reading mode, treating as paused", "err", err)
		mode = store.Paused
	}

	if age, ok := r.evidenceAge(d); ok && r.MaxEvidenceAge > 0 && age > r.MaxEvidenceAge {
		var done []store.Action
		for _, a := range d.Actions {
			if a.Type == "notify" {
				continue
			}
			done = append(done, r.record1(ctx, store.Action{DecisionID: d.DecisionID, Type: a.Type, Target: a.Target,
				Result: "skipped", Detail: fmt.Sprintf("stale evidence: attack last seen %s ago", age.Round(time.Second))}))
		}
		return done
	}

	var done []store.Action
	notifyTarget := ""
	for _, a := range d.Actions {
		switch a.Type {
		case "block_ip":
			done = append(done, r.block(ctx, d, a.Target, mode))
		case "lock_account":
			done = append(done, r.lock(ctx, d, a.Target, mode))
		case "notify":
			notifyTarget = a.Target
		default:
			done = append(done, r.record1(ctx, store.Action{DecisionID: d.DecisionID, Type: a.Type, Target: a.Target, Result: "refused", Detail: "unknown action"}))
		}
	}
	// last, so the alert can say what actually happened
	if notifyTarget != "" && !alreadyHandled(done) {
		if r.quiet(d, done) {
			done = append(done, r.record1(ctx, store.Action{DecisionID: d.DecisionID, Type: "notify",
				Target: d.Verdict, Result: "skipped", Detail: "repeat alert for " + d.KeyValue}))
		} else {
			done = append(done, r.alert(ctx, d, mode, done))
		}
	}
	return done
}

func (r *Responder) evidenceAge(d Decision) (time.Duration, bool) {
	if d.EvidenceLastSeen == "" {
		return 0, false
	}
	t, err := time.Parse(time.RFC3339Nano, d.EvidenceLastSeen)
	if err != nil {
		return 0, false
	}
	return r.now().Sub(t), true
}

func (r *Responder) block(ctx context.Context, d Decision, target string, mode store.Mode) store.Action {
	act := store.Action{DecisionID: d.DecisionID, Type: "block_ip", Target: target}
	ip, err := r.Guard.CheckTarget(target)
	if err != nil {
		act.Result, act.Detail = "refused", err.Error()
		return r.record1(ctx, act)
	}
	// Several rules usually fire on the same attack within milliseconds. Only the
	// first one bans; the rest must not push the IP up the ladder.
	if until, ok, err := r.State.ActiveUntil(ctx, ip.String()); err == nil && ok && until.After(r.now()) {
		act.Result, act.Detail = "skipped", "already banned until "+until.UTC().Format(time.RFC3339)
		return r.record1(ctx, act)
	}
	prior, err := r.State.PriorBans(ctx, ip.String(), r.now().Add(-r.Guard.Config().LadderWindow))
	if err != nil {
		act.Result, act.Detail = "failed", "reading ban history: "+err.Error()
		return r.record1(ctx, act)
	}
	ttl := r.Guard.TTL(prior)
	act.TTLSeconds = int(ttl.Seconds())

	switch mode {
	case store.Paused:
		act.Result, act.Detail = "skipped", "responder paused"
		return r.record1(ctx, act)
	case store.DryRun:
		act.Result, act.Detail = "dry_run", fmt.Sprintf("would ban for %s (ban #%d)", ttl, prior+1)
		return r.record1(ctx, act)
	}

	if !r.Guard.AllowBan() {
		r.tripBreaker(ctx)
		act.Result, act.Detail = "refused", "circuit breaker tripped, responder paused"
		return r.record1(ctx, act)
	}
	if err := r.Firewall.Ban(ctx, ip, ttl); err != nil {
		act.Result, act.Detail = "failed", err.Error()
		return r.record1(ctx, act)
	}
	act.Result, act.Detail = "applied", fmt.Sprintf("banned for %s (ban #%d)", ttl, prior+1)
	if err := r.recordBan(ctx, ip.String(), ttl); err != nil {
		// The firewall has the ban, so the attacker is out. Reconcile adds the
		// record later; until then the ban is missing from the dashboard and
		// does not count toward the ladder.
		r.Log.Error("ban applied but not recorded", "ip", ip, "err", err)
		act.Detail += "; not saved to state: " + err.Error()
		_ = r.Alerts.Notify(ctx, notify.Alert{
			Title:    "Bulwark: ban applied but not saved",
			Body:     fmt.Sprintf("%s is banned on the firewall, but saving the ban failed (%v). It will not show on the dashboard until the next reconcile adds it.", ip, err),
			Urgent:   true,
			Tags:     []string{"warning"},
			Category: "system",
		})
	}
	return r.record1(ctx, act)
}

func (r *Responder) recordBan(ctx context.Context, ip string, ttl time.Duration) error {
	var err error
	for try := 0; try < 3; try++ {
		if try > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(try) * 200 * time.Millisecond):
			}
		}
		if err = r.State.RecordBan(ctx, ip, r.now(), ttl); err == nil {
			return nil
		}
	}
	return err
}

func (r *Responder) lock(ctx context.Context, d Decision, user string, mode store.Mode) store.Action {
	act := store.Action{DecisionID: d.DecisionID, Type: "lock_account", Target: user}
	switch {
	case user == "":
		act.Result, act.Detail = "refused", "no account given"
	case mode == store.Paused:
		act.Result, act.Detail = "skipped", "responder paused"
	case mode == store.DryRun:
		act.Result, act.Detail = "dry_run", "would lock account"
	case r.Locker == nil:
		act.Result, act.Detail = "failed", "no account lock hook configured"
	default:
		if err := r.Locker.Lock(ctx, user); err != nil {
			act.Result, act.Detail = "failed", err.Error()
		} else {
			act.Result, act.Detail = "applied", "account locked"
		}
	}
	return r.record1(ctx, act)
}

func (r *Responder) tripBreaker(ctx context.Context) {
	if err := r.State.SetMode(ctx, store.Paused); err != nil {
		r.Log.Error("could not pause after breaker trip", "err", err)
	}
	max := r.Guard.Config().MaxBansPerMinute
	r.Log.Error("circuit breaker tripped", "max_per_minute", max)
	_ = r.Alerts.Notify(ctx, notify.Alert{
		Title:    "Bulwark paused: circuit breaker tripped",
		Body:     fmt.Sprintf("More than %d bans in one minute. Automatic responses are paused until someone runs:\nbulwark-responder ctl mode enforce", max),
		Urgent:   true,
		Tags:     []string{"warning"},
		Category: "system",
	})
	r.record1(ctx, store.Action{Type: "mode", Target: string(store.Paused), Result: "applied", Detail: "circuit breaker"})
}

func (r *Responder) alert(ctx context.Context, d Decision, mode store.Mode, done []store.Action) store.Action {
	a := BuildAlert(d, mode, done)
	act := store.Action{DecisionID: d.DecisionID, Type: "notify", Target: a.Category, Result: "applied"}
	if err := r.Alerts.Notify(ctx, a); err != nil {
		act.Result, act.Detail = "failed", err.Error()
	}
	return r.record1(ctx, act)
}

func (r *Responder) quiet(d Decision, done []store.Action) bool {
	if r.AlertQuiet <= 0 {
		return false
	}
	for _, a := range done {
		if a.Result == "applied" {
			return false
		}
	}
	key := d.Verdict + "|" + d.KeyField + "=" + d.KeyValue
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lastAlert == nil {
		r.lastAlert = map[string]time.Time{}
	}
	if last, ok := r.lastAlert[key]; ok && r.now().Sub(last) < r.AlertQuiet {
		return true
	}
	r.lastAlert[key] = r.now()
	return false
}

// alreadyHandled is true when every action was skipped because an earlier
// decision already banned the IP: the human was told then.
func alreadyHandled(done []store.Action) bool {
	if len(done) == 0 {
		return false
	}
	for _, a := range done {
		if a.Result != "skipped" || !strings.HasPrefix(a.Detail, "already banned") {
			return false
		}
	}
	return true
}

func BuildAlert(d Decision, mode store.Mode, done []store.Action) notify.Alert {
	var title string
	category := d.Verdict
	switch d.Verdict {
	case "block":
		title = fmt.Sprintf("Blocked %s (score %d)", d.KeyValue, d.Score)
	default:
		title = fmt.Sprintf("Review %s=%s (score %d)", d.KeyField, d.KeyValue, d.Score)
	}
	if mode != store.Enforce {
		title = "[" + string(mode) + "] " + title
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n\n", d.RuleID, d.RuleName)
	for _, reason := range d.Reasons {
		fmt.Fprintf(&b, "%+d  %s\n", reason.Points, reason.Reason)
	}
	if len(done) > 0 {
		b.WriteString("\n")
		for _, a := range done {
			fmt.Fprintf(&b, "%s %s: %s", a.Type, a.Target, a.Result)
			if a.Detail != "" {
				fmt.Fprintf(&b, " (%s)", a.Detail)
			}
			b.WriteString("\n")
		}
	}
	tags := []string{"shield"}
	if d.Verdict == "block" {
		tags = []string{"no_entry"}
	}
	return notify.Alert{Title: title, Body: b.String(), Urgent: d.Verdict == "block", Tags: tags, Category: category}
}

// Unblock is the manual undo. It also records the ban as a false positive.
func (r *Responder) Unblock(ctx context.Context, target, actor string) error {
	ip, err := r.Guard.CheckTarget(target)
	if err != nil && !errors.Is(err, policy.ErrAllowlisted) && !errors.Is(err, policy.ErrPrivate) {
		return err
	}
	act := store.Action{Type: "unblock_ip", Target: ip.String(), Actor: actor, Result: "applied"}
	if err := r.Firewall.Unban(ctx, ip); err != nil {
		act.Result, act.Detail = "failed", err.Error()
	}
	_ = r.State.ClearBan(ctx, ip.String())
	r.record1(ctx, act)
	if act.Result != "applied" {
		return errors.New(act.Detail)
	}
	if r.Feedback != nil {
		return r.Feedback(ctx, ip.String(), actor)
	}
	return nil
}

func (r *Responder) Unlock(ctx context.Context, user, actor string) error {
	if r.Locker == nil {
		return errors.New("no account lock hook configured")
	}
	act := store.Action{Type: "unlock_account", Target: user, Actor: actor, Result: "applied"}
	err := r.Locker.Unlock(ctx, user)
	if err != nil {
		act.Result, act.Detail = "failed", err.Error()
	}
	r.record1(ctx, act)
	return err
}

func (r *Responder) SetMode(ctx context.Context, m store.Mode, actor string) error {
	if err := r.State.SetMode(ctx, m); err != nil {
		return err
	}
	r.record1(ctx, store.Action{Type: "mode", Target: string(m), Actor: actor, Result: "applied"})
	return nil
}

func (r *Responder) record(ctx context.Context, a store.Action) []store.Action {
	return []store.Action{r.record1(ctx, a)}
}

func (r *Responder) record1(ctx context.Context, a store.Action) store.Action {
	a.At = r.now().UTC()
	if a.Actor == "" {
		a.Actor = "auto"
	}
	if err := r.State.Audit(ctx, a); err != nil {
		r.Log.Error("audit write failed", "err", err)
	}
	level := slog.LevelInfo
	if a.Result == "failed" || a.Result == "refused" {
		level = slog.LevelWarn
	}
	r.Log.Log(ctx, level, "action", "type", a.Type, "target", a.Target, "result", a.Result, "detail", a.Detail)
	return a
}
