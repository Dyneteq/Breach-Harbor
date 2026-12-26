package firewall

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// call records one invocation made through the runner seam.
type call struct {
	name  string
	args  []string
	stdin string
}

// fakeRunner is a scriptable runner used to assert the exact argv a
// backend issues, without touching a real nft/iptables/ipset/pfctl
// binary.
type fakeRunner struct {
	lookPath func(name string) (string, error)
	run      func(ctx context.Context, name string, args ...string) ([]byte, error)
	runStdin func(ctx context.Context, stdin string, name string, args ...string) ([]byte, error)
	calls    []call
}

func (f *fakeRunner) LookPath(name string) (string, error) {
	if f.lookPath != nil {
		return f.lookPath(name)
	}
	return "/usr/sbin/" + name, nil
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, call{name: name, args: append([]string(nil), args...)})
	if f.run != nil {
		return f.run(ctx, name, args...)
	}
	return nil, nil
}

func (f *fakeRunner) RunStdin(ctx context.Context, stdin string, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, call{name: name, args: append([]string(nil), args...), stdin: stdin})
	if f.runStdin != nil {
		return f.runStdin(ctx, stdin, name, args...)
	}
	return nil, nil
}

func mustPrefix(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, aerr := netip.ParseAddr(s)
		if aerr != nil {
			t.Fatalf("invalid address %q: %v", s, err)
		}
		return netip.PrefixFrom(a, a.BitLen())
	}
	return p
}

func containsCall(calls []call, name string, argSubstr string) bool {
	for _, c := range calls {
		if c.name != name {
			continue
		}
		if strings.Contains(strings.Join(c.args, " "), argSubstr) {
			return true
		}
	}
	return false
}

func TestNFTables_Init_CreatesDedicatedTableOnly(t *testing.T) {
	fr := &fakeRunner{run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "nft" && len(args) >= 3 && args[0] == "list" && args[1] == "table" {
			return nil, errors.New("no such table")
		}
		return nil, nil
	}}
	b := NewNFTables(fr)
	if err := b.Init(context.Background()); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if !containsCall(fr.calls, "nft", "add table inet breachharbor") {
		t.Errorf("expected a call creating table inet breachharbor, got %+v", fr.calls)
	}
	for _, c := range fr.calls {
		joined := strings.Join(c.args, " ")
		if strings.Contains(joined, "table") && !strings.Contains(joined, "breachharbor") {
			t.Errorf("nft call touched something outside the breachharbor table: %+v", c)
		}
	}
}

func TestNFTables_Init_DoesNotDuplicateRules(t *testing.T) {
	fr := &fakeRunner{run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if args[0] == "list" && args[1] == "chain" {
			return []byte("ip saddr @blocked4 drop\nip6 saddr @blocked6 drop\n"), nil
		}
		return nil, nil
	}}
	if err := NewNFTables(fr).Init(context.Background()); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if containsCall(fr.calls, "nft", "add rule") {
		t.Errorf("rules already present must not be added again, got %+v", fr.calls)
	}
}

func TestNFTables_Block_SplitsByFamily(t *testing.T) {
	fr := &fakeRunner{}
	b := NewNFTables(fr)
	targets := []Target{
		{Addr: mustPrefix(t, "203.0.113.44/32")},
		{Addr: mustPrefix(t, "2001:db8::1/128")},
	}
	if err := b.Block(context.Background(), targets); err != nil {
		t.Fatalf("Block: %v", err)
	}
	if !containsCall(fr.calls, "nft", "blocked4") {
		t.Errorf("expected a call touching blocked4 for the v4 target, got %+v", fr.calls)
	}
	if !containsCall(fr.calls, "nft", "blocked6") {
		t.Errorf("expected a call touching blocked6 for the v6 target, got %+v", fr.calls)
	}
	if !containsCall(fr.calls, "nft", "203.0.113.44") {
		t.Errorf("expected the v4 address in argv, got %+v", fr.calls)
	}
}

func TestNFTables_Flush_DeletesTableOnly(t *testing.T) {
	fr := &fakeRunner{}
	b := NewNFTables(fr)
	if err := b.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if len(fr.calls) != 2 {
		t.Fatalf("expected an existence check plus one delete call, got %+v", fr.calls)
	}
	last := fr.calls[len(fr.calls)-1]
	want := []string{"delete", "table", "inet", "breachharbor"}
	if strings.Join(last.args, " ") != strings.Join(want, " ") {
		t.Errorf("flush args = %v, want %v", last.args, want)
	}
}

func TestNFTables_Flush_NoopWhenNeverInitialized(t *testing.T) {
	fr := &fakeRunner{run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return nil, errors.New("no such table")
	}}
	b := NewNFTables(fr)
	if err := b.Flush(context.Background()); err != nil {
		t.Fatalf("Flush on never-initialized backend should be a no-op, got: %v", err)
	}
	if len(fr.calls) != 1 {
		t.Fatalf("expected only the existence check, got %+v", fr.calls)
	}
}

func TestNFTables_Available_NoBinary(t *testing.T) {
	fr := &fakeRunner{lookPath: func(name string) (string, error) {
		return "", errors.New("not found")
	}}
	b := NewNFTables(fr)
	if err := b.Available(context.Background()); err == nil {
		t.Fatal("expected an error when nft is not on PATH")
	}
}

func TestNFTables_NeverShellsOut(t *testing.T) {
	// Regression guard: every argv element must be a discrete token,
	// never a single string containing shell metacharacters intended
	// for interpretation (e.g. "; rm -rf /").
	fr := &fakeRunner{}
	b := NewNFTables(fr)
	evil := "1.2.3.4/32"
	_ = b.Block(context.Background(), []Target{{Addr: mustPrefix(t, evil)}})
	for _, c := range fr.calls {
		for _, a := range c.args {
			if strings.ContainsAny(a, ";|&$`") && !strings.Contains(a, "1.2.3.4") {
				t.Errorf("unexpected shell metacharacter in argv token %q", a)
			}
		}
	}
}

func TestIPSet_Init_CreatesDedicatedResourcesOnly(t *testing.T) {
	fr := &fakeRunner{run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		// Everything reports "does not exist yet" so Init does its full job.
		if len(args) > 0 && (args[0] == "list" || args[0] == "-L" || args[0] == "-C") {
			return nil, errors.New("not found")
		}
		return nil, nil
	}}
	b := NewIPSet(fr)
	if err := b.Init(context.Background()); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if !containsCall(fr.calls, "ipset", "create bh-blocked4") {
		t.Errorf("expected creation of bh-blocked4, got %+v", fr.calls)
	}
	if !containsCall(fr.calls, "ipset", "create bh-blocked6") {
		t.Errorf("expected creation of bh-blocked6, got %+v", fr.calls)
	}
	if !containsCall(fr.calls, "iptables", "-N BREACHHARBOR") {
		t.Errorf("expected creation of chain BREACHHARBOR, got %+v", fr.calls)
	}
	if !containsCall(fr.calls, "ip6tables", "-N BREACHHARBOR6") {
		t.Errorf("expected creation of chain BREACHHARBOR6, got %+v", fr.calls)
	}
}

func TestIPSet_Block_UsesExistFlag(t *testing.T) {
	fr := &fakeRunner{}
	b := NewIPSet(fr)
	targets := []Target{{Addr: mustPrefix(t, "198.51.100.9")}}
	if err := b.Block(context.Background(), targets); err != nil {
		t.Fatalf("Block: %v", err)
	}
	if !containsCall(fr.calls, "ipset", "add bh-blocked4 198.51.100.9 -exist") {
		t.Errorf("expected idempotent -exist add, got %+v", fr.calls)
	}
}

func TestIPSet_Flush_RemovesJumpChainAndSet(t *testing.T) {
	fr := &fakeRunner{}
	b := NewIPSet(fr)
	if err := b.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if !containsCall(fr.calls, "iptables", "-D INPUT -j BREACHHARBOR") {
		t.Errorf("expected jump removal, got %+v", fr.calls)
	}
	if !containsCall(fr.calls, "iptables", "-X BREACHHARBOR") {
		t.Errorf("expected chain deletion, got %+v", fr.calls)
	}
	if !containsCall(fr.calls, "ipset", "destroy bh-blocked4") {
		t.Errorf("expected set destruction, got %+v", fr.calls)
	}
}

func TestParseNFTSetElements(t *testing.T) {
	out := []byte(`table inet breachharbor {
	set blocked4 {
		type ipv4_addr
		flags interval
		elements = { 203.0.113.44, 198.51.100.9 }
	}
}`)
	targets := parseNFTSetElements(out)
	if len(targets) != 2 {
		t.Fatalf("got %d targets, want 2: %+v", len(targets), targets)
	}
}

// TestParseNFTSetElements_WrapsAcrossMultipleLines is a regression
// guard: nft wraps element lists once a set has more than a handful of
// entries (this is verbatim the shape of a real 23-address blocklist),
// putting the opening "{" on the "elements =" line but the closing "}"
// several lines later — a same-line-only check silently returns zero.
func TestParseNFTSetElements_WrapsAcrossMultipleLines(t *testing.T) {
	out := []byte(`	set blocked4 {
		type ipv4_addr
		flags interval
		elements = { 39.171.240.69, 45.148.10.141,
			     45.148.10.147, 45.148.10.151,
			     45.148.10.152, 45.148.10.157,
			     45.153.34.41, 45.173.221.26,
			     50.116.72.11, 59.24.133.197,
			     80.94.92.179, 83.219.249.173,
			     91.92.40.239, 103.229.125.106,
			     107.167.34.125, 118.37.214.187,
			     193.32.162.84, 195.178.110.30,
			     195.178.110.137, 195.178.110.228,
			     203.154.158.195, 211.223.107.86,
			     220.196.191.58 }
	}`)
	targets := parseNFTSetElements(out)
	if len(targets) != 23 {
		t.Fatalf("got %d targets, want 23: %+v", len(targets), targets)
	}
}

// TestParseNFTSetElements_EmptySet must not treat a set with no
// elements line at all (nft omits it entirely rather than printing
// "elements = { }") as an error — just zero targets.
func TestParseNFTSetElements_EmptySet(t *testing.T) {
	out := []byte(`	set blocked6 {
		type ipv6_addr
		flags interval
	}`)
	targets := parseNFTSetElements(out)
	if len(targets) != 0 {
		t.Errorf("got %d targets, want 0: %+v", len(targets), targets)
	}
}

func TestParseIPSetSave(t *testing.T) {
	out := []byte("create bh-blocked4 hash:ip family inet\nadd bh-blocked4 203.0.113.44\nadd bh-blocked4 198.51.100.9\n")
	targets := parseIPSetSave("bh-blocked4", out)
	if len(targets) != 2 {
		t.Fatalf("got %d targets, want 2: %+v", len(targets), targets)
	}
}

func TestNFTables_Status_DumpsFullRuleset(t *testing.T) {
	fr := &fakeRunner{run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return []byte("table inet other { ... }\ntable inet breachharbor { ... }\n"), nil
	}}
	b := NewNFTables(fr)
	out, err := b.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !strings.Contains(out, "table inet other") {
		t.Errorf("expected Status to include tables beyond breach-harbor's own, got %q", out)
	}
	if !containsCall(fr.calls, "nft", "list ruleset") {
		t.Errorf("expected `nft list ruleset`, got %+v", fr.calls)
	}
}

func TestIPSet_Status_CombinesIptablesAndIpset(t *testing.T) {
	fr := &fakeRunner{run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		switch name {
		case "iptables":
			return []byte("-A INPUT -j BREACHHARBOR\n"), nil
		case "ip6tables":
			return nil, errors.New("ip6tables not available")
		case "ipset":
			return []byte("Name: bh-blocked4\n"), nil
		}
		return nil, nil
	}}
	b := NewIPSet(fr)
	out, err := b.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !strings.Contains(out, "-A INPUT -j BREACHHARBOR") {
		t.Errorf("expected iptables -S output in the dump, got %q", out)
	}
	if !strings.Contains(out, "unavailable") {
		t.Errorf("expected the ip6tables failure to be noted inline, not swallowed, got %q", out)
	}
	if !strings.Contains(out, "Name: bh-blocked4") {
		t.Errorf("expected ipset list output in the dump, got %q", out)
	}
}

func TestDetect_UnknownBackend(t *testing.T) {
	if _, err := Detect(context.Background(), "bogus"); err == nil {
		t.Fatal("expected an error for an unknown backend name")
	}
}

func TestDetect_NoneAvailable(t *testing.T) {
	// Detect uses the real execRunner internally for its candidates, so
	// on a machine with neither nft nor iptables (or in a sandboxed
	// test environment) it must return a clear error, not panic.
	_, err := Detect(context.Background(), "auto")
	if err != nil && !strings.Contains(err.Error(), "no usable firewall backend") {
		t.Errorf("unexpected error shape: %v", err)
	}
}
