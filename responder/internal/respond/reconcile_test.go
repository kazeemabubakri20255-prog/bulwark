package respond

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kazeemabubakri20255-prog/bulwark/responder/internal/store"
)

func TestBanStillReportedWhenSavingFails(t *testing.T) {
	g := newRig(t, store.Enforce, "")
	g.st.RecordErr = errors.New("redis down")
	acts := g.handle(decision("block", "src_ip", "8.8.4.4", "block_ip:8.8.4.4"))
	if results(acts) != "block_ip=applied" || !strings.Contains(acts[0].Detail, "not saved to state: redis down") {
		t.Fatalf("got %s %q", results(acts), acts[0].Detail)
	}
	if g.fw.Bans[ip] != time.Hour {
		t.Fatalf("firewall ban = %s", g.fw.Bans[ip])
	}
	if len(g.alerts.got) != 1 || g.alerts.got[0].Category != "system" || !g.alerts.got[0].Urgent {
		t.Fatalf("alerts %+v", g.alerts.got)
	}
}

func TestReconcileSavesUnrecordedBan(t *testing.T) {
	g := newRig(t, store.Enforce, "")
	g.fw.Bans[ip] = 40 * time.Minute
	acts, err := g.r.Reconcile(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if results(acts) != "reconcile=applied" {
		t.Fatalf("got %s", results(acts))
	}
	if g.st.Active[ip.String()] != g.now.Add(40*time.Minute) || len(g.st.History[ip.String()]) != 1 {
		t.Fatalf("state %v %v", g.st.Active, g.st.History)
	}
	if len(g.alerts.got) != 1 {
		t.Fatalf("alerts %+v", g.alerts.got)
	}
	// saved now, so a repeat offender moves up the ladder
	g.now = g.now.Add(time.Hour)
	delete(g.fw.Bans, ip)
	g.st.Active = map[string]time.Time{}
	g.handle(decision("block", "src_ip", "8.8.4.4", "block_ip:8.8.4.4"))
	if g.fw.Bans[ip] != 24*time.Hour {
		t.Fatalf("second ban = %s, want 24h", g.fw.Bans[ip])
	}
}

func TestReconcileRestoresBanTheFirewallLost(t *testing.T) {
	g := newRig(t, store.Enforce, "")
	g.st.Active[ip.String()] = g.now.Add(30 * time.Minute)
	acts, _ := g.r.Reconcile(context.Background())
	if results(acts) != "reconcile=applied" || g.fw.Bans[ip] != 30*time.Minute {
		t.Fatalf("got %s, firewall %v", results(acts), g.fw.Bans)
	}
	if len(g.st.History[ip.String()]) != 0 {
		t.Fatal("restoring a ban must not count as a new one")
	}
}

func TestReconcileDoesNotRestoreUnlessEnforcing(t *testing.T) {
	for _, mode := range []store.Mode{store.Paused, store.DryRun} {
		g := newRig(t, mode, "")
		g.st.Active[ip.String()] = g.now.Add(30 * time.Minute)
		acts, _ := g.r.Reconcile(context.Background())
		if results(acts) != "reconcile=skipped" || len(g.fw.Bans) != 0 {
			t.Fatalf("%s: got %s, firewall %v", mode, results(acts), g.fw.Bans)
		}
	}
}

func TestReconcileQuietWhenTheyAgree(t *testing.T) {
	g := newRig(t, store.Enforce, "")
	g.fw.Bans[ip] = time.Hour
	g.st.Active[ip.String()] = g.now.Add(time.Hour)
	g.st.Active["8.8.8.8"] = g.now.Add(-time.Minute) // expired, the firewall dropped it
	acts, err := g.r.Reconcile(context.Background())
	if err != nil || len(acts) != 0 || len(g.alerts.got) != 0 || len(g.fw.Bans) != 1 {
		t.Fatalf("got %s %v, alerts %d, firewall %v", results(acts), err, len(g.alerts.got), g.fw.Bans)
	}
}

func TestReconcileNeverRestoresAnAllowlistedIP(t *testing.T) {
	g := newRig(t, store.Enforce, "8.8.4.0/24")
	g.st.Active[ip.String()] = g.now.Add(30 * time.Minute)
	acts, _ := g.r.Reconcile(context.Background())
	if results(acts) != "reconcile=refused" || len(g.fw.Bans) != 0 {
		t.Fatalf("got %s, firewall %v", results(acts), g.fw.Bans)
	}
	if _, ok := g.st.Active[ip.String()]; ok {
		t.Fatal("record should be cleared")
	}
}
