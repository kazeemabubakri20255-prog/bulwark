package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"time"
)

type Firewall interface {
	Ban(ctx context.Context, ip netip.Addr, ttl time.Duration) error
	Unban(ctx context.Context, ip netip.Addr) error
	// List returns every banned IP and how long its ban has left.
	List(ctx context.Context) (map[netip.Addr]time.Duration, error)
}

// NFT bans by adding elements to timeout sets in an existing nftables table.
// The edge's ruleset (lab/edge/ruleset.nft.tmpl) creates the table and sets.
type NFT struct {
	Family string
	Table  string
	SetV4  string
	SetV6  string

	run func(ctx context.Context, args ...string) ([]byte, error)
}

func NewNFT(family, table string) *NFT {
	return &NFT{
		Family: family,
		Table:  table,
		SetV4:  "blocklist_v4",
		SetV6:  "blocklist_v6",
		run: func(ctx context.Context, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, "nft", args...).CombinedOutput()
		},
	}
}

func (n *NFT) set(ip netip.Addr) string {
	if ip.Is4() {
		return n.SetV4
	}
	return n.SetV6
}

func (n *NFT) Ban(ctx context.Context, ip netip.Addr, ttl time.Duration) error {
	if ttl < time.Second {
		return fmt.Errorf("ttl %s too short", ttl)
	}
	// delete first so a repeat ban gets the new timeout instead of keeping the old one
	_ = n.Unban(ctx, ip)
	elem := fmt.Sprintf("%s timeout %ds", ip, int(ttl.Seconds()))
	out, err := n.run(ctx, "add", "element", n.Family, n.Table, n.set(ip), "{", elem, "}")
	if err != nil {
		return fmt.Errorf("nft add %s: %v: %s", ip, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (n *NFT) Unban(ctx context.Context, ip netip.Addr) error {
	out, err := n.run(ctx, "delete", "element", n.Family, n.Table, n.set(ip), "{", ip.String(), "}")
	if err != nil {
		return fmt.Errorf("nft delete %s: %v: %s", ip, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (n *NFT) List(ctx context.Context) (map[netip.Addr]time.Duration, error) {
	bans := map[netip.Addr]time.Duration{}
	for _, set := range []string{n.SetV4, n.SetV6} {
		out, err := n.run(ctx, "-j", "list", "set", n.Family, n.Table, set)
		if err != nil {
			return nil, fmt.Errorf("nft list %s: %v: %s", set, err, strings.TrimSpace(string(out)))
		}
		if err := parseSet(out, bans); err != nil {
			return nil, fmt.Errorf("nft list %s: %w", set, err)
		}
	}
	return bans, nil
}

// parseSet reads `nft -j list set` output. Elements added with a timeout come
// back as {"elem": {"val": ip, "expires": seconds}}, others as a bare string.
func parseSet(out []byte, bans map[netip.Addr]time.Duration) error {
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return err
	}
	for _, item := range doc.Nftables {
		if item.Set == nil {
			continue
		}
		for _, raw := range item.Set.Elem {
			var val string
			var left time.Duration
			var timed struct {
				Elem struct {
					Val     string `json:"val"`
					Expires int64  `json:"expires"`
				} `json:"elem"`
			}
			if json.Unmarshal(raw, &val) != nil {
				if err := json.Unmarshal(raw, &timed); err != nil {
					return err
				}
				val, left = timed.Elem.Val, time.Duration(timed.Elem.Expires)*time.Second
			}
			ip, err := netip.ParseAddr(val)
			if err != nil {
				continue
			}
			bans[ip] = left
		}
	}
	return nil
}

// Memory is a Firewall for tests.
type Memory struct {
	mu   sync.Mutex
	Bans map[netip.Addr]time.Duration
	Err  error
}

func NewMemory() *Memory { return &Memory{Bans: map[netip.Addr]time.Duration{}} }

func (m *Memory) Ban(_ context.Context, ip netip.Addr, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Err != nil {
		return m.Err
	}
	m.Bans[ip] = ttl
	return nil
}

func (m *Memory) Unban(_ context.Context, ip netip.Addr) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.Bans, ip)
	return nil
}

func (m *Memory) List(context.Context) (map[netip.Addr]time.Duration, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[netip.Addr]time.Duration, len(m.Bans))
	for ip, ttl := range m.Bans {
		out[ip] = ttl
	}
	return out, nil
}
