package respond

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/kazeemabubakri20255-prog/bulwark/responder/internal/firewall"
	"github.com/kazeemabubakri20255-prog/bulwark/responder/internal/notify"
	"github.com/kazeemabubakri20255-prog/bulwark/responder/internal/policy"
	"github.com/kazeemabubakri20255-prog/bulwark/responder/internal/store"
)

var key = []byte("test-signing-key")

type alerts struct{ got []notify.Alert }

func (a *alerts) Notify(_ context.Context, al notify.Alert) error {
	a.got = append(a.got, al)
	return nil
}

type locker struct {
	locked map[string]bool
	err    error
}

func (l *locker) Lock(_ context.Context, u string) error {
	if l.err != nil {
		return l.err
	}
	l.locked[u] = true
	return nil
}

func (l *locker) Unlock(_ context.Context, u string) error {
	delete(l.locked, u)
	return nil
}

type rig struct {
	r      *Responder
	fw     *firewall.Memory
	st     *store.Memory
	alerts *alerts
	lock   *locker
	now    time.Time
}

func newRig(t *testing.T, mode store.Mode, allow string) *rig {
	t.Helper()
	cfg := policy.DefaultConfig()
	cfg.Allowlist, _ = policy.ParsePrefixes(allow)
	g := &rig{fw: firewall.NewMemory(), st: store.NewMemory(mode), alerts: &alerts{},
		lock: &locker{locked: map[string]bool{}}, now: time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)}
	g.r = &Responder{
		Guard: policy.NewGuard(cfg), Firewall: g.fw, State: g.st, Locker: g.lock, Alerts: g.alerts,
		SigningKey: key, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now: func() time.Time { return g.now }, AlertQuiet: 10 * time.Minute,
	}
	return g
}

func decision(verdict, key, value string, actions ...string) string {
	d := map[string]any{
		"decision_id": "D1", "rule_id": "R1", "rule_name": "fast-bruteforce", "key_field": key,
		"key_value": value, "score": 95, "verdict": verdict, "summary": "x",
		"reasons": []map[string]any{{"points": 40, "reason": "R1 fired"}, {"points": 25, "reason": "reputation 90%"}},
	}
	var acts []map[string]string
	for _, a := range actions {
		typ, target, _ := strings.Cut(a, ":")
		acts = append(acts, map[string]string{"type": typ, "target": target})
	}
	d["actions"] = acts
	b, _ := json.Marshal(d)
	return string(b)
}

func (g *rig) handle(payload string) []store.Action {
	return g.r.Handle(context.Background(), payload, Sign(key, []byte(payload)))
}

func results(acts []store.Action) string {
	var parts []string
	for _, a := range acts {
		parts = append(parts, a.Type+"="+a.Result)
	}
	return strings.Join(parts, " ")
}

var ip = netip.MustParseAddr("8.8.4.4")

func TestBlockBansAndAlerts(t *testing.T) {
	g := newRig(t, store.Enforce, "")
	acts := g.handle(decision("block", "src_ip", "8.8.4.4", "block_ip:8.8.4.4", "notify:telegram"))
	if results(acts) != "block_ip=applied notify=applied" {
		t.Fatalf("got %s", results(acts))
	}
	if g.fw.Bans[ip] != time.Hour {
		t.Fatalf("ban = %s, want 1h", g.fw.Bans[ip])
	}
	a := g.alerts.got[0]
	if a.Title != "Blocked 8.8.4.4 (score 95)" || !a.Urgent || !strings.Contains(a.Body, "block_ip 8.8.4.4: applied") {
		t.Fatalf("alert %+v", a)
	}
	if len(g.st.Actions) != 2 {
		t.Fatalf("audit has %d entries", len(g.st.Actions))
	}
}

func TestBadSignatureRefused(t *testing.T) {
	g := newRig(t, store.Enforce, "")
	p := decision("block", "src_ip", "8.8.4.4", "block_ip:8.8.4.4")
	for _, sig := range []string{"", "deadbeef", Sign([]byte("other-key"), []byte(p))} {
		acts := g.r.Handle(context.Background(), p, sig)
		if results(acts) != "decision=refused" {
			t.Fatalf("sig %q: got %s", sig, results(acts))
		}
	}
	tampered := strings.Replace(p, "8.8.4.4", "9.9.9.9", -1)
	if results(g.r.Handle(context.Background(), tampered, Sign(key, []byte(p)))) != "decision=refused" {
		t.Fatal("decision edited after signing was accepted")
	}
	if len(g.fw.Bans) != 0 {
		t.Fatal("unsigned decision caused a ban")
	}
}

func TestLadderEscalatesRepeatOffenders(t *testing.T) {
	g := newRig(t, store.Enforce, "")
	cfg := g.r.Guard.Config()
	cfg.Ladder = []time.Duration{time.Minute, 10 * time.Minute, time.Hour}
	g.r.Guard = policy.NewGuard(cfg)
	want := []time.Duration{time.Minute, 10 * time.Minute, time.Hour, time.Hour}
	for i, w := range want {
		g.handle(decision("block", "src_ip", "8.8.4.4", "block_ip:8.8.4.4"))
		if g.fw.Bans[ip] != w {
			t.Fatalf("ban %d: %s, want %s", i+1, g.fw.Bans[ip], w)
		}
		g.now = g.now.Add(w + time.Minute) // comes back after the ban expires
	}
	// bans older than the 7-day window no longer count
	g.now = g.now.Add(8 * 24 * time.Hour)
	g.handle(decision("block", "src_ip", "8.8.4.4", "block_ip:8.8.4.4"))
	if g.fw.Bans[ip] != time.Minute {
		t.Fatalf("after 8 quiet days: %s, want the first step again", g.fw.Bans[ip])
	}
}

func TestModes(t *testing.T) {
	for _, tc := range []struct {
		mode  store.Mode
		want  string
		title string
	}{
		{store.DryRun, "block_ip=dry_run lock_account=dry_run notify=applied", "[dry-run] Blocked"},
		{store.Paused, "block_ip=skipped lock_account=skipped notify=applied", "[paused] Blocked"},
	} {
		g := newRig(t, tc.mode, "")
		acts := g.handle(decision("block", "src_ip", "8.8.4.4", "block_ip:8.8.4.4", "lock_account:alice", "notify:x"))
		if results(acts) != tc.want {
			t.Errorf("%s: got %s", tc.mode, results(acts))
		}
		if len(g.fw.Bans) != 0 || len(g.lock.locked) != 0 {
			t.Errorf("%s: something was actually done", tc.mode)
		}
		if !strings.HasPrefix(g.alerts.got[0].Title, tc.title) {
			t.Errorf("%s: alert title %q", tc.mode, g.alerts.got[0].Title)
		}
	}
}

func TestAllowlistedAndPrivateNeverBanned(t *testing.T) {
	g := newRig(t, store.Enforce, "8.8.4.0/24")
	for _, target := range []string{"8.8.4.4", "10.0.0.5", "127.0.0.1", "garbage"} {
		acts := g.handle(decision("block", "src_ip", target, "block_ip:"+target))
		if acts[0].Result != "refused" {
			t.Errorf("%s: %s", target, acts[0].Result)
		}
	}
	if len(g.fw.Bans) != 0 {
		t.Fatalf("bans: %v", g.fw.Bans)
	}
}

func TestCircuitBreakerPausesResponder(t *testing.T) {
	g := newRig(t, store.Enforce, "")
	for i := 0; i < 31; i++ {
		target := netip.AddrFrom4([4]byte{8, 8, byte(i / 250), byte(1 + i%250)}).String()
		g.handle(decision("block", "src_ip", target, "block_ip:"+target))
	}
	if len(g.fw.Bans) != 30 {
		t.Fatalf("%d bans, want 30 before the breaker trips", len(g.fw.Bans))
	}
	if m, _ := g.st.Mode(context.Background()); m != store.Paused {
		t.Fatalf("mode %s after breaker, want paused", m)
	}
	last := g.alerts.got[len(g.alerts.got)-1]
	if !strings.Contains(last.Title, "circuit breaker") || last.Category != "system" {
		t.Fatalf("no breaker alert, last was %q", last.Title)
	}
	// stays paused: the next decision is skipped, not applied
	acts := g.handle(decision("block", "src_ip", "8.8.9.9", "block_ip:8.8.9.9"))
	if acts[0].Result != "skipped" {
		t.Fatalf("after breaker: %s", acts[0].Result)
	}
}

func TestLockAccount(t *testing.T) {
	g := newRig(t, store.Enforce, "")
	acts := g.handle(decision("escalate", "username", "alice", "lock_account:alice", "notify:x"))
	if results(acts) != "lock_account=applied notify=applied" || !g.lock.locked["alice"] {
		t.Fatalf("got %s, locked=%v", results(acts), g.lock.locked)
	}
	if !strings.HasPrefix(g.alerts.got[0].Title, "Review username=alice") {
		t.Fatalf("title %q", g.alerts.got[0].Title)
	}
}

func TestLockFailureIsReported(t *testing.T) {
	g := newRig(t, store.Enforce, "")
	g.lock.err = errors.New("lock endpoint returned HTTP 503")
	acts := g.handle(decision("block", "src_ip", "8.8.4.4", "block_ip:8.8.4.4", "lock_account:alice", "notify:x"))
	if results(acts) != "block_ip=applied lock_account=failed notify=applied" {
		t.Fatalf("got %s", results(acts))
	}
	if !strings.Contains(g.alerts.got[0].Body, "lock_account alice: failed") {
		t.Fatal("alert hides the failed lock")
	}
}

func TestFirewallFailureIsReported(t *testing.T) {
	g := newRig(t, store.Enforce, "")
	g.fw.Err = errors.New("nft: table not found")
	acts := g.handle(decision("block", "src_ip", "8.8.4.4", "block_ip:8.8.4.4"))
	if acts[0].Result != "failed" || len(g.st.Active) != 0 {
		t.Fatalf("got %+v active=%v", acts[0], g.st.Active)
	}
}

func TestUnblock(t *testing.T) {
	g := newRig(t, store.Enforce, "")
	g.handle(decision("block", "src_ip", "8.8.4.4", "block_ip:8.8.4.4"))
	if err := g.r.Unblock(context.Background(), "8.8.4.4", "kazeem"); err != nil {
		t.Fatal(err)
	}
	if len(g.fw.Bans) != 0 || len(g.st.Active) != 0 {
		t.Fatal("ban still in place")
	}
	last := g.st.Actions[len(g.st.Actions)-1]
	if last.Type != "unblock_ip" || last.Actor != "kazeem" {
		t.Fatalf("audit %+v", last)
	}
}

func TestUnknownActionRefused(t *testing.T) {
	g := newRig(t, store.Enforce, "")
	acts := g.handle(decision("block", "src_ip", "8.8.4.4", "wipe_disk:all"))
	if results(acts) != "wipe_disk=refused" {
		t.Fatalf("got %s", results(acts))
	}
}

func TestSeveralRulesOnOneAttackBanOnce(t *testing.T) {
	// R1, R3 and R7 fired on the same Hydra burst: found in the lab, where each
	// decision used to push the IP one step up the ladder (1h, 24h, 7d).
	g := newRig(t, store.Enforce, "")
	for i := 0; i < 3; i++ {
		g.handle(decision("block", "src_ip", "8.8.4.4", "block_ip:8.8.4.4", "notify:x"))
		g.now = g.now.Add(10 * time.Millisecond)
	}
	if g.fw.Bans[ip] != time.Hour {
		t.Fatalf("ban = %s, want 1h", g.fw.Bans[ip])
	}
	if len(g.alerts.got) != 1 {
		t.Fatalf("%d alerts for one attack, want 1", len(g.alerts.got))
	}
	if n := len(g.st.History["8.8.4.4"]); n != 1 {
		t.Fatalf("ban history has %d entries, want 1", n)
	}
}

func TestAccountLockStillHappensWhenIPAlreadyBanned(t *testing.T) {
	g := newRig(t, store.Enforce, "")
	g.handle(decision("block", "src_ip", "8.8.4.4", "block_ip:8.8.4.4", "notify:x"))
	acts := g.handle(decision("block", "src_ip", "8.8.4.4", "block_ip:8.8.4.4", "lock_account:alice", "notify:x"))
	if results(acts) != "block_ip=skipped lock_account=applied notify=applied" {
		t.Fatalf("got %s", results(acts))
	}
}

func TestRepeatAlertsThrottledWhilePaused(t *testing.T) {
	// seen in the lab: a paused responder sent 4 alerts for one Hydra run
	g := newRig(t, store.Paused, "")
	for i := 0; i < 4; i++ {
		g.handle(decision("block", "src_ip", "8.8.4.4", "block_ip:8.8.4.4", "notify:x"))
		g.now = g.now.Add(time.Second)
	}
	if len(g.alerts.got) != 1 {
		t.Fatalf("%d alerts, want 1", len(g.alerts.got))
	}
	g.now = g.now.Add(11 * time.Minute)
	g.handle(decision("block", "src_ip", "8.8.4.4", "block_ip:8.8.4.4", "notify:x"))
	if len(g.alerts.got) != 2 {
		t.Fatal("alert not sent again after the quiet period")
	}
}

func TestThrottleNeverHidesANewAction(t *testing.T) {
	g := newRig(t, store.Enforce, "")
	g.handle(decision("escalate", "username", "alice", "notify:x"))
	g.handle(decision("escalate", "username", "alice", "lock_account:alice", "notify:x"))
	if len(g.alerts.got) != 2 || !strings.Contains(g.alerts.got[1].Body, "lock_account alice: applied") {
		t.Fatalf("lock alert was throttled: %d alerts", len(g.alerts.got))
	}
}

func TestStaleEvidenceIsRecordedNotActedOn(t *testing.T) {
	g := newRig(t, store.Enforce, "")
	g.r.MaxEvidenceAge = 10 * time.Minute
	var d map[string]any
	_ = json.Unmarshal([]byte(decision("block", "src_ip", ip.String(), "block_ip:"+ip.String(), "lock_account:alice", "notify:block")), &d)
	d["evidence_last_seen"] = g.now.Add(-3 * time.Hour).Format(time.RFC3339Nano)
	b, _ := json.Marshal(d)
	acts := g.handle(string(b))
	if got := results(acts); got != "block_ip=skipped lock_account=skipped" {
		t.Fatalf("actions = %s", got)
	}
	if _, banned := g.fw.Bans[ip]; banned {
		t.Fatal("banned on stale evidence")
	}
	if !strings.Contains(acts[0].Detail, "stale evidence") {
		t.Fatalf("detail = %q", acts[0].Detail)
	}

	d["evidence_last_seen"] = g.now.Add(-time.Minute).Format(time.RFC3339Nano)
	b, _ = json.Marshal(d)
	if got := results(g.handle(string(b))); !strings.HasPrefix(got, "block_ip=applied") {
		t.Fatalf("fresh evidence: %s", got)
	}
}

func TestFeedBlockWithoutEvidenceIsNotStale(t *testing.T) {
	g := newRig(t, store.Enforce, "")
	g.r.MaxEvidenceAge = 10 * time.Minute
	var d map[string]any
	_ = json.Unmarshal([]byte(decision("block", "src_ip", ip.String(), "block_ip:"+ip.String(), "notify:block")), &d)
	d["rule_id"] = "FEED"
	d["rule_name"] = "threat feed"
	d["evidence_last_seen"] = ""
	b, _ := json.Marshal(d)
	acts := g.handle(string(b))
	if got := results(acts); !strings.HasPrefix(got, "block_ip=applied") {
		t.Fatalf("feed block should ban, got %s", got)
	}
	if g.fw.Bans[ip] != time.Hour {
		t.Fatalf("ban = %s, want 1h", g.fw.Bans[ip])
	}
}
