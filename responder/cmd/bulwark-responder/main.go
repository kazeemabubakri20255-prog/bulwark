// bulwark-responder carries out the scorer's decisions: nftables bans,
// account locks and alerts.
//
//	bulwark-responder              run the daemon
//	bulwark-responder ctl ...      mode | unblock | unlock | status (see usage)
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/kazeemabubakri20255-prog/bulwark/responder/internal/firewall"
	"github.com/kazeemabubakri20255-prog/bulwark/responder/internal/lock"
	"github.com/kazeemabubakri20255-prog/bulwark/responder/internal/notify"
	"github.com/kazeemabubakri20255-prog/bulwark/responder/internal/policy"
	"github.com/kazeemabubakri20255-prog/bulwark/responder/internal/respond"
	"github.com/kazeemabubakri20255-prog/bulwark/responder/internal/store"
)

const (
	streamDecisions = "bulwark:decisions"
	streamCommands  = "bulwark:commands"
	streamFeedback  = "bulwark:feedback"
	group           = "responder"
	heartbeatKey    = "bulwark:responder:heartbeat"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envDuration(key string, def time.Duration) time.Duration {
	if d, err := time.ParseDuration(os.Getenv(key)); err == nil {
		return d
	}
	return def
}

func build(log *slog.Logger) (*respond.Responder, *redis.Client, error) {
	opt, err := redis.ParseURL(env("REDIS_URL", "redis://redis:6379/0"))
	if err != nil {
		return nil, nil, err
	}
	rdb := redis.NewClient(opt)

	cfg := policy.DefaultConfig()
	if cfg.Allowlist, err = policy.ParsePrefixes(os.Getenv("ALLOWLIST")); err != nil {
		return nil, nil, err
	}
	cfg.AllowPrivate = os.Getenv("LAB_MODE") == "1"
	if v := os.Getenv("BAN_LADDER"); v != "" {
		if cfg.Ladder, err = policy.ParseLadder(v); err != nil {
			return nil, nil, err
		}
	}
	if v := os.Getenv("MAX_BANS_PER_MINUTE"); v != "" {
		if cfg.MaxBansPerMinute, err = strconv.Atoi(v); err != nil || cfg.MaxBansPerMinute < 1 {
			return nil, nil, fmt.Errorf("MAX_BANS_PER_MINUTE=%q", v)
		}
	}
	defaultMode, err := store.ParseMode(env("DEFAULT_MODE", string(store.Enforce)))
	if err != nil {
		return nil, nil, err
	}

	var channels []notify.Notifier
	for _, u := range strings.Split(os.Getenv("NTFY_URL"), ",") {
		if u = strings.TrimSpace(u); u != "" {
			channels = append(channels, notify.Ntfy{URL: u})
		}
	}
	if u := os.Getenv("DISCORD_WEBHOOK_URL"); u != "" {
		channels = append(channels, notify.Discord{WebhookURL: u})
	}
	if t, c := os.Getenv("TELEGRAM_BOT_TOKEN"), os.Getenv("TELEGRAM_CHAT_ID"); t != "" && c != "" {
		channels = append(channels, notify.Telegram{Token: t, ChatID: c, BaseURL: os.Getenv("TELEGRAM_API_URL")})
	}

	key := os.Getenv("SIGNING_KEY")
	if key == "" {
		log.Warn("SIGNING_KEY not set: decisions are not verified")
	}

	r := &respond.Responder{
		Guard:          policy.NewGuard(cfg),
		Firewall:       firewall.NewNFT(env("NFT_FAMILY", "inet"), env("NFT_TABLE", "bulwark")),
		State:          &store.Redis{R: rdb, DefaultMode: defaultMode},
		Alerts:         notify.Fanout{Notifiers: channels, Log: log},
		SigningKey:     []byte(key),
		Log:            log,
		AlertQuiet:     10 * time.Minute,
		CommandKey:     []byte(os.Getenv("COMMAND_KEY")),
		MaxEvidenceAge: envDuration("MAX_EVIDENCE_AGE", 10*time.Minute),
		Feedback: func(ctx context.Context, ip, actor string) error {
			return rdb.XAdd(ctx, &redis.XAddArgs{Stream: streamFeedback, Values: map[string]any{
				"ip": ip, "label": "false_positive", "actor": actor, "at": time.Now().UTC().Format(time.RFC3339),
			}}).Err()
		},
	}
	if u := os.Getenv("ACCOUNT_LOCK_URL"); u != "" {
		r.Locker = lock.HTTP{LockURL: u, UnlockURL: os.Getenv("ACCOUNT_UNLOCK_URL"), Token: os.Getenv("ACCOUNT_LOCK_TOKEN")}
	}
	return r, rdb, nil
}

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	r, rdb, err := build(log)
	if err != nil {
		log.Error("config", "err", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if len(os.Args) > 1 && os.Args[1] == "ctl" {
		if err := ctl(ctx, r, rdb, os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		return
	}
	if err := run(ctx, r, rdb, log); err != nil && !errors.Is(err, context.Canceled) {
		log.Error("stopped", "err", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, r *respond.Responder, rdb *redis.Client, log *slog.Logger) error {
	for _, st := range []string{streamDecisions, streamCommands} {
		err := rdb.XGroupCreateMkStream(ctx, st, group, "0").Err()
		if err != nil && !strings.Contains(err.Error(), "BUSYGROUP") {
			return err
		}
	}
	consumer, _ := os.Hostname()
	mode, _ := r.State.Mode(ctx)
	cfg := r.Guard.Config()
	log.Info("responder running", "mode", mode, "ladder", cfg.Ladder, "allowlist", len(cfg.Allowlist),
		"lab_mode", cfg.AllowPrivate, "channels", r.Alerts.(notify.Fanout).Channels(), "commands", len(r.CommandKey) > 0)

	every := envDuration("RECONCILE_EVERY", 2*time.Minute)
	var reconciled time.Time

	// "0" first: anything delivered to us before a crash and never acked
	next := "0"
	for ctx.Err() == nil {
		rdb.Set(ctx, heartbeatKey, time.Now().Unix(), 30*time.Second)
		if time.Since(reconciled) >= every {
			reconciled = time.Now()
			if fixed, err := r.Reconcile(ctx); err != nil {
				log.Error("reconcile", "err", err)
			} else if len(fixed) > 0 {
				log.Warn("reconcile fixed bans", "count", len(fixed))
			}
		}
		res, err := rdb.XReadGroup(ctx, &redis.XReadGroupArgs{
			Group: group, Consumer: consumer, Streams: []string{streamDecisions, streamCommands, next, next},
			Count: 50, Block: time.Second,
		}).Result()
		if errors.Is(err, redis.Nil) {
			next = ">"
			continue
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			log.Error("read", "err", err)
			time.Sleep(time.Second)
			continue
		}
		got := 0
		for _, s := range res {
			for _, m := range s.Messages {
				got++
				sig, _ := m.Values["sig"].(string)
				if s.Stream == streamCommands {
					payload, _ := m.Values["command"].(string)
					if err := r.Command(ctx, payload, sig); err != nil {
						log.Warn("command", "id", m.ID, "err", err)
					}
				} else {
					payload, _ := m.Values["decision"].(string)
					r.Handle(ctx, payload, sig)
				}
				rdb.XAck(ctx, s.Stream, group, m.ID)
			}
		}
		if got == 0 {
			next = ">"
		}
	}
	return ctx.Err()
}

const usage = `usage: bulwark-responder ctl <command>
  mode [enforce|dry-run|paused]   show or set the mode
  unblock <ip>                    remove a ban (recorded as a false positive)
  unlock <username>               unlock an account
  status                          mode, active bans, recent actions
  health                          exit 1 if the daemon's heartbeat is stale`

func ctl(ctx context.Context, r *respond.Responder, rdb *redis.Client, args []string) error {
	actor := env("BULWARK_ACTOR", "cli")
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "mode":
		if len(args) == 1 {
			m, err := r.State.Mode(ctx)
			fmt.Println(m)
			return err
		}
		m, err := store.ParseMode(args[1])
		if err != nil {
			return err
		}
		return r.SetMode(ctx, m, actor)
	case "unblock":
		if len(args) != 2 {
			return errors.New(usage)
		}
		return r.Unblock(ctx, args[1], actor)
	case "unlock":
		if len(args) != 2 {
			return errors.New(usage)
		}
		return r.Unlock(ctx, args[1], actor)
	case "status":
		return status(ctx, r, rdb)
	case "health":
		ts, err := rdb.Get(ctx, heartbeatKey).Int64()
		if err != nil || time.Since(time.Unix(ts, 0)) > 15*time.Second {
			return errors.New("no recent heartbeat")
		}
		return nil
	}
	return errors.New(usage)
}

func status(ctx context.Context, r *respond.Responder, rdb *redis.Client) error {
	m, err := r.State.Mode(ctx)
	if err != nil {
		return err
	}
	fmt.Println("mode:", m)
	bans, err := rdb.HGetAll(ctx, store.KeyActiveBans).Result()
	if err != nil {
		return err
	}
	fmt.Printf("active bans (%d):\n", len(bans))
	now := time.Now()
	for ip, until := range bans {
		t, err := time.Parse(time.RFC3339, until)
		if err == nil && t.Before(now) {
			continue
		}
		fmt.Printf("  %-40s until %s\n", ip, until)
	}
	msgs, err := rdb.XRevRangeN(ctx, store.StreamActions, "+", "-", 10).Result()
	if err != nil {
		return err
	}
	fmt.Println("recent actions:")
	for _, msg := range msgs {
		fmt.Println(" ", msg.Values["action"])
	}
	return nil
}
