package respond

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/kazeemabubakri20255-prog/bulwark/responder/internal/store"
)

// Command is a manual action from the dashboard, sent on bulwark:commands.
type Command struct {
	ID    string    `json:"id"`
	Cmd   string    `json:"cmd"` // unblock, unlock, mode
	Arg   string    `json:"arg"`
	Actor string    `json:"actor"`
	At    time.Time `json:"at"`
}

const commandMaxAge = 2 * time.Minute

var ErrRefused = errors.New("command refused")

func (r *Responder) Command(ctx context.Context, payload, sig string) error {
	refuse := func(why string) error {
		r.record1(ctx, store.Action{Type: "command", Result: "refused", Detail: why})
		return fmt.Errorf("%w: %s", ErrRefused, why)
	}
	if len(r.CommandKey) == 0 {
		return refuse("no COMMAND_KEY configured")
	}
	if !hmac.Equal([]byte(Sign(r.CommandKey, []byte(payload))), []byte(sig)) {
		return refuse("bad or missing signature")
	}
	var c Command
	if err := json.Unmarshal([]byte(payload), &c); err != nil {
		return refuse("unreadable command")
	}
	if age := r.now().Sub(c.At); age > commandMaxAge || age < -commandMaxAge {
		return refuse("stale command " + c.ID)
	}
	actor := c.Actor
	if actor == "" {
		actor = "dashboard"
	}
	switch c.Cmd {
	case "unblock":
		return r.Unblock(ctx, c.Arg, actor)
	case "unlock":
		return r.Unlock(ctx, c.Arg, actor)
	case "mode":
		m, err := store.ParseMode(c.Arg)
		if err != nil {
			return refuse(err.Error())
		}
		return r.SetMode(ctx, m, actor)
	}
	return refuse("unknown command " + c.Cmd)
}
