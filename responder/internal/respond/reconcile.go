package respond

import (
	"context"
	"fmt"
	"time"

	"github.com/kazeemabubakri20255-prog/bulwark/responder/internal/notify"
	"github.com/kazeemabubakri20255-prog/bulwark/responder/internal/store"
)

// Reconcile makes the firewall and the recorded bans agree.
//
// A ban on the firewall with no record means saving it failed after the ban
// went in: the record is added for the time it has left. A record with no ban
// on the firewall means the firewall lost it (an edge restart, a flushed
// ruleset): in enforce mode the ban is put back for the time it has left.
// Releases clear both, so neither case can undo a human's decision.
func (r *Responder) Reconcile(ctx context.Context) ([]store.Action, error) {
	live, err := r.Firewall.List(ctx)
	if err != nil {
		return nil, err
	}
	recorded, err := r.State.ActiveBans(ctx)
	if err != nil {
		return nil, err
	}
	now := r.now()
	var done []store.Action

	for ip, left := range live {
		if until, ok := recorded[ip.String()]; ok && until.After(now) {
			continue
		}
		if left <= 0 {
			left = r.Guard.TTL(0)
		}
		act := store.Action{Type: "reconcile", Target: ip.String(), TTLSeconds: int(left.Seconds())}
		if err := r.State.RecordBan(ctx, ip.String(), now, left); err != nil {
			act.Result, act.Detail = "failed", "ban on the firewall, saving it failed again: "+err.Error()
		} else {
			act.Result, act.Detail = "applied", "ban was on the firewall but not saved; saved it"
		}
		done = append(done, r.record1(ctx, act))
	}

	mode, err := r.State.Mode(ctx)
	if err != nil {
		mode = store.Paused
	}
	for target, until := range recorded {
		left := until.Sub(now).Truncate(time.Second)
		if left < time.Second {
			continue
		}
		ip, err := r.Guard.CheckTarget(target)
		if err != nil {
			act := store.Action{Type: "reconcile", Target: target, Result: "refused", Detail: "recorded ban not allowed now: " + err.Error()}
			if cerr := r.State.ClearBan(ctx, target); cerr != nil {
				act.Detail += "; clearing the record failed: " + cerr.Error()
			}
			done = append(done, r.record1(ctx, act))
			continue
		}
		if _, ok := live[ip]; ok {
			continue
		}
		act := store.Action{Type: "reconcile", Target: target, TTLSeconds: int(left.Seconds())}
		switch {
		case mode != store.Enforce:
			act.Result, act.Detail = "skipped", fmt.Sprintf("ban missing from the firewall, not restored in %s mode", mode)
		default:
			if err := r.Firewall.Ban(ctx, ip, left); err != nil {
				act.Result, act.Detail = "failed", "ban missing from the firewall, restoring it failed: "+err.Error()
			} else {
				act.Result, act.Detail = "applied", fmt.Sprintf("ban was missing from the firewall; restored for %s", left)
			}
		}
		done = append(done, r.record1(ctx, act))
	}

	if len(done) > 0 {
		body := ""
		for _, a := range done {
			body += fmt.Sprintf("%s: %s\n", a.Target, a.Detail)
		}
		_ = r.Alerts.Notify(ctx, notify.Alert{
			Title:    fmt.Sprintf("Bulwark fixed %d ban record(s)", len(done)),
			Body:     body,
			Tags:     []string{"warning"},
			Category: "system",
		})
	}
	return done, nil
}
