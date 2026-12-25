package firewall

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func fake() (*NFT, *[]string) {
	var calls []string
	n := NewNFT("inet", "bulwark")
	n.run = func(_ context.Context, args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		if args[0] == "delete" {
			return []byte("Error: Could not process rule: No such file or directory"), errors.New("exit status 1")
		}
		return nil, nil
	}
	return n, &calls
}

func TestBanCommands(t *testing.T) {
	n, calls := fake()
	if err := n.Ban(context.Background(), netip.MustParseAddr("203.0.113.9"), time.Hour); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"delete element inet bulwark blocklist_v4 { 203.0.113.9 }",
		"add element inet bulwark blocklist_v4 { 203.0.113.9 timeout 3600s }",
	}
	if strings.Join(*calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s", strings.Join(*calls, "\n"))
	}
}

func TestBanV6UsesV6Set(t *testing.T) {
	n, calls := fake()
	_ = n.Ban(context.Background(), netip.MustParseAddr("2001:db8::9"), 24*time.Hour)
	if !strings.Contains((*calls)[1], "blocklist_v6 { 2001:db8::9 timeout 86400s }") {
		t.Fatalf("got %q", (*calls)[1])
	}
}

func TestBanErrorIncludesNftOutput(t *testing.T) {
	n := NewNFT("inet", "bulwark")
	n.run = func(_ context.Context, args ...string) ([]byte, error) {
		return []byte("Error: No such file or directory; did you mean table 'bulwark'"), errors.New("exit status 1")
	}
	err := n.Ban(context.Background(), netip.MustParseAddr("203.0.113.9"), time.Hour)
	if err == nil || !strings.Contains(err.Error(), "did you mean") {
		t.Fatalf("got %v", err)
	}
}

func TestRejectsTinyTTL(t *testing.T) {
	n, _ := fake()
	if err := n.Ban(context.Background(), netip.MustParseAddr("203.0.113.9"), 0); err == nil {
		t.Fatal("zero ttl accepted (nft would make the ban permanent)")
	}
}

func TestListReadsBothSets(t *testing.T) {
	n := NewNFT("inet", "bulwark")
	n.run = func(_ context.Context, args ...string) ([]byte, error) {
		if args[len(args)-1] == "blocklist_v4" {
			return []byte(`{"nftables": [{"metainfo": {"version": "1.0.6"}}, {"set": {"family": "inet", "name": "blocklist_v4", "table": "bulwark", "type": "ipv4_addr", "flags": ["timeout"], "elem": [{"elem": {"val": "172.30.0.8", "timeout": 3600, "expires": 3541}}, {"elem": {"val": "172.30.0.9", "timeout": 86400, "expires": 86000}}]}}]}`), nil
		}
		return []byte(`{"nftables": [{"metainfo": {"version": "1.0.6"}}, {"set": {"family": "inet", "name": "blocklist_v6", "table": "bulwark", "type": "ipv6_addr", "flags": ["timeout"], "elem": ["2001:db8::1"]}}]}`), nil
	}
	bans, err := n.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]time.Duration{"172.30.0.8": 3541 * time.Second, "172.30.0.9": 86000 * time.Second, "2001:db8::1": 0}
	if len(bans) != len(want) {
		t.Fatalf("got %v", bans)
	}
	for ip, left := range want {
		if bans[netip.MustParseAddr(ip)] != left {
			t.Fatalf("%s: got %s, want %s", ip, bans[netip.MustParseAddr(ip)], left)
		}
	}
}

func TestListEmptySetAndErrors(t *testing.T) {
	n := NewNFT("inet", "bulwark")
	n.run = func(_ context.Context, args ...string) ([]byte, error) {
		return []byte(`{"nftables": [{"set": {"name": "x", "flags": ["timeout"]}}]}`), nil
	}
	if bans, err := n.List(context.Background()); err != nil || len(bans) != 0 {
		t.Fatalf("got %v %v", bans, err)
	}
	n.run = func(context.Context, ...string) ([]byte, error) {
		return []byte("Error: No such file or directory"), errors.New("exit status 1")
	}
	if _, err := n.List(context.Background()); err == nil || !strings.Contains(err.Error(), "No such file") {
		t.Fatalf("got %v", err)
	}
}
