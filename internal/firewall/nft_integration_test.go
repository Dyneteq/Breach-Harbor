package firewall

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestNFTables_RealKernel runs the backend against the real nft binary.
// A fake runner accepts any argv, which is how a chain definition nft
// rejects once shipped. It changes the ruleset of the current network
// namespace, so it only runs on request:
//
//	sudo unshare -n env BH_NFT_INTEGRATION=1 go test ./internal/firewall -run RealKernel
func TestNFTables_RealKernel(t *testing.T) {
	if os.Getenv("BH_NFT_INTEGRATION") == "" {
		t.Skip("set BH_NFT_INTEGRATION=1 inside a throwaway network namespace to run")
	}
	ctx := context.Background()
	b := NewNFTables(nil)
	t.Cleanup(func() { _ = b.Flush(ctx) })

	// The state v0.6.1 left behind: table and sets, but no chain.
	for _, args := range [][]string{
		{"add", "table", nftFamily, nftTable},
		{"add", "set", nftFamily, nftTable, nftSet4, "{ type ipv4_addr; flags interval; }"},
	} {
		if out, err := exec.Command("nft", args...).CombinedOutput(); err != nil {
			t.Fatalf("setup: %v: %s", err, out)
		}
	}

	for i := 0; i < 2; i++ {
		if err := b.Init(ctx); err != nil {
			t.Fatalf("Init #%d: %v", i+1, err)
		}
	}
	targets := []Target{{Addr: mustPrefix(t, "203.0.113.44/32")}, {Addr: mustPrefix(t, "2001:db8::1/128")}}
	for i := 0; i < 2; i++ {
		if err := b.Block(ctx, targets); err != nil {
			t.Fatalf("Block #%d: %v", i+1, err)
		}
	}

	out, err := exec.Command("nft", "list", "chain", nftFamily, nftTable, nftChain).CombinedOutput()
	if err != nil {
		t.Fatalf("list chain: %v: %s", err, out)
	}
	for _, want := range []string{"hook input", "ip saddr @blocked4 drop", "ip6 saddr @blocked6 drop"} {
		if n := strings.Count(string(out), want); n != 1 {
			t.Errorf("chain has %d of %q, want 1:\n%s", n, want, out)
		}
	}
	if got, err := b.List(ctx); err != nil || len(got) != 2 {
		t.Errorf("List = %v, %v; want 2 targets", got, err)
	}
	if err := b.Flush(ctx); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if b.tableExists(ctx) {
		t.Error("table still exists after Flush")
	}
}
