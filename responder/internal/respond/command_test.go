package respond

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/kazeemabubakri20255-prog/bulwark/responder/internal/store"
)

var cmdKey = []byte("test-command-key")

func (g *rig) command(cmd, arg string, at time.Time, k []byte) error {
	b, _ := json.Marshal(Command{ID: "C1", Cmd: cmd, Arg: arg, Actor: "kazeem", At: at})
	return g.r.Command(context.Background(), string(b), Sign(k, b))
}

func TestCommandUnblockRecordsFeedback(t *testing.T) {
	g := newRig(t, store.Enforce, "")
	g.r.CommandKey = cmdKey
	var fed []string
	g.r.Feedback = func(_ context.Context, ip, actor string) error {
		fed = append(fed, ip+" "+actor)
		return nil
	}
	g.handle(decision("block", "src_ip", ip.String(), "block_ip:"+ip.String(), "notify:block"))
	if _, ok := g.fw.Bans[ip]; !ok {
		t.Fatal("setup: not banned")
	}
	if err := g.command("unblock", ip.String(), g.now, cmdKey); err != nil {
		t.Fatal(err)
	}
	if _, ok := g.fw.Bans[ip]; ok {
		t.Fatal("still banned")
	}
	if len(fed) != 1 || fed[0] != ip.String()+" kazeem" {
		t.Fatalf("feedback = %v", fed)
	}
	last := g.st.Actions[len(g.st.Actions)-1]
	if last.Type != "unblock_ip" || last.Actor != "kazeem" {
		t.Fatalf("audit = %+v", last)
	}
}

func TestCommandMode(t *testing.T) {
	g := newRig(t, store.Enforce, "")
	g.r.CommandKey = cmdKey
	if err := g.command("mode", "paused", g.now, cmdKey); err != nil {
		t.Fatal(err)
	}
	if m, _ := g.st.Mode(context.Background()); m != store.Paused {
		t.Fatalf("mode = %s", m)
	}
}

func TestCommandRefusals(t *testing.T) {
	g := newRig(t, store.Enforce, "")
	g.r.CommandKey = cmdKey
	cases := map[string]error{
		"bad key":  g.command("mode", "paused", g.now, []byte("wrong")),
		"stale":    g.command("mode", "paused", g.now.Add(-10*time.Minute), cmdKey),
		"bad mode": g.command("mode", "off", g.now, cmdKey),
		"bad cmd":  g.command("reboot", "", g.now, cmdKey),
	}
	for name, err := range cases {
		if !errors.Is(err, ErrRefused) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if m, _ := g.st.Mode(context.Background()); m != store.Enforce {
		t.Fatalf("mode changed to %s", m)
	}
	g.r.CommandKey = nil
	if err := g.command("mode", "paused", g.now, cmdKey); !errors.Is(err, ErrRefused) {
		t.Fatalf("no key: err = %v", err)
	}
}
