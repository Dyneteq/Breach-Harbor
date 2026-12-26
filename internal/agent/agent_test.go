package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Dyneteq/Breach-Harbor/internal/feed"
	"github.com/Dyneteq/Breach-Harbor/internal/firewall"
	"github.com/Dyneteq/Breach-Harbor/internal/logsource"
	"github.com/Dyneteq/Breach-Harbor/internal/store"
)

// fakeBackend records firewall calls without touching a real nft/
// iptables binary.
type fakeBackend struct {
	initCalls    int
	blockCalls   int
	unblockCalls int
	blocked      []firewall.Target
	blockErr     error
	listErr      error
	statusText   string
	statusErr    error
}

func (f *fakeBackend) Name() string                        { return "fake" }
func (f *fakeBackend) Available(ctx context.Context) error { return nil }
func (f *fakeBackend) Init(ctx context.Context) error      { f.initCalls++; return nil }
func (f *fakeBackend) List(ctx context.Context) ([]firewall.Target, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.blocked, nil
}
func (f *fakeBackend) Status(ctx context.Context) (string, error) { return f.statusText, f.statusErr }
func (f *fakeBackend) Flush(ctx context.Context) error            { return nil }
func (f *fakeBackend) Unblock(ctx context.Context, targets []firewall.Target) error {
	f.unblockCalls++
	return nil
}
func (f *fakeBackend) Block(ctx context.Context, targets []firewall.Target) error {
	f.blockCalls++
	f.blocked = append(f.blocked, targets...)
	return f.blockErr
}

func newTestAgent(t *testing.T, enforce bool) (*Agent, *store.FileStore, *fakeBackend, *[]string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	fw := &fakeBackend{}
	cfg := Default()
	cfg.DataDir = dir
	cfg.Enforce = enforce

	a := New(cfg, st, fw, nil, nil)
	var logs []string
	a.Logf = func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }
	return a, st, fw, &logs
}

func sshEvent(ip netip.Addr) logsource.Event {
	return logsource.Event{Source: "auth.log", Kind: logsource.EventSSHFailedLogin, IP: ip, Time: time.Now()}
}

// hasTag reports whether any line in lines has tag as its second
// whitespace-separated field — the live-status log's format is
// "HH:MM:SS <tag>  <message>" (see Agent.emit), and strings.Fields
// collapses the tag column's padding so this is robust to width
// changes there.
func hasTag(lines []string, tag string) bool {
	for _, l := range lines {
		fields := strings.Fields(l)
		if len(fields) >= 2 && fields[1] == tag {
			return true
		}
	}
	return false
}

func TestAgent_DryRun_LogsWouldBlockOnThresholdCross_NeverTouchesFirewall(t *testing.T) {
	a, st, fw, logs := newTestAgent(t, false)
	ip := mustAddr(t, "203.0.113.44")

	// 4 x +15 = 60 >= threshold 50.
	for i := 0; i < 4; i++ {
		a.handleEvent(context.Background(), sshEvent(ip))
	}

	off, ok, err := st.GetOffender(ip)
	if err != nil || !ok {
		t.Fatalf("expected offender to be persisted, ok=%v err=%v", ok, err)
	}
	if off.Blocked {
		t.Error("dry run must never set Blocked=true")
	}
	if off.Events != 4 {
		t.Errorf("Events = %d, want 4", off.Events)
	}
	if fw.blockCalls != 0 {
		t.Errorf("dry run must never call firewall.Block, got %d calls", fw.blockCalls)
	}

	if !hasTag(*logs, "would") {
		t.Errorf("expected a 'would' log line once threshold crossed, got logs: %v", *logs)
	}
}

func TestAgent_Enforcing_BlocksOnThresholdCross_ExactlyOnce(t *testing.T) {
	a, st, fw, logs := newTestAgent(t, true)
	ip := mustAddr(t, "203.0.113.44")

	for i := 0; i < 6; i++ {
		a.handleEvent(context.Background(), sshEvent(ip))
	}

	off, ok, err := st.GetOffender(ip)
	if err != nil || !ok {
		t.Fatalf("expected offender to be persisted, ok=%v err=%v", ok, err)
	}
	if !off.Blocked {
		t.Error("expected Blocked=true after enforcing crossed the threshold")
	}
	if off.BlockedAt == nil {
		t.Error("expected BlockedAt to be set")
	}
	if fw.blockCalls != 1 {
		t.Errorf("expected exactly 1 firewall.Block call (sticky — no re-block on later events), got %d", fw.blockCalls)
	}

	if !hasTag(*logs, "block") {
		t.Errorf("expected a 'block' log line, got logs: %v", *logs)
	}
}

func TestAgent_SubThresholdEvents_NeverBlock(t *testing.T) {
	a, st, fw, _ := newTestAgent(t, true)
	ip := mustAddr(t, "203.0.113.44")

	a.handleEvent(context.Background(), sshEvent(ip)) // single event, score 15 < 50

	off, ok, _ := st.GetOffender(ip)
	if !ok {
		t.Fatal("expected the offender to still be tracked")
	}
	if off.Blocked {
		t.Error("expected a single sub-threshold event not to trigger a block")
	}
	if fw.blockCalls != 0 {
		t.Errorf("expected 0 firewall.Block calls, got %d", fw.blockCalls)
	}
}

func TestAgent_FeedMatch_InstantlyBlockEligible(t *testing.T) {
	a, st, fw, _ := newTestAgent(t, true)
	ip := mustAddr(t, "198.51.100.9")
	rangePrefix, err := netip.ParsePrefix("198.51.100.0/24")
	if err != nil {
		t.Fatal(err)
	}
	a.feedEntries = []feed.Entry{{Prefix: rangePrefix, Provider: "spamhaus", Reason: "spamhaus DROP"}}

	// A single ssh event (score 15 alone) should be forced over
	// threshold by the feed match on the very first observation.
	a.handleEvent(context.Background(), sshEvent(ip))

	if fw.blockCalls != 1 {
		t.Errorf("expected the feed match to make a single sub-threshold event instantly block-eligible, got %d Block calls", fw.blockCalls)
	}
	off, _, _ := st.GetOffender(ip)
	found := false
	for _, s := range off.Sources {
		if s == "feed:spamhaus" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected Sources to include feed:spamhaus, got %v", off.Sources)
	}
}

func TestAgent_BlockFailure_DoesNotMarkBlocked(t *testing.T) {
	a, st, fw, logs := newTestAgent(t, true)
	fw.blockErr = fmt.Errorf("permission denied")
	ip := mustAddr(t, "203.0.113.44")

	for i := 0; i < 4; i++ {
		a.handleEvent(context.Background(), sshEvent(ip))
	}

	off, _, _ := st.GetOffender(ip)
	if off.Blocked {
		t.Error("a failed firewall.Block must not be recorded as Blocked=true")
	}
	found := false
	for _, l := range *logs {
		if strings.Contains(l, "block failed") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a block-failed log line, got: %v", *logs)
	}
}

// fakeFail2ban lets tests control whether a given IP reads as already
// banned without shelling out to a real fail2ban-client.
type fakeFail2ban struct {
	banned map[string]bool
	calls  int
}

func (f *fakeFail2ban) Banned(ctx context.Context, ip netip.Addr) bool {
	f.calls++
	return f.banned[ip.String()]
}

func TestAgent_Enforcing_SkipsFirewallBlock_WhenFail2banAlreadyBannedIP(t *testing.T) {
	a, st, fw, logs := newTestAgent(t, true)
	ip := mustAddr(t, "203.0.113.44")
	f2b := &fakeFail2ban{banned: map[string]bool{ip.String(): true}}
	a.Fail2ban = f2b

	for i := 0; i < 4; i++ {
		a.handleEvent(context.Background(), sshEvent(ip))
	}

	if f2b.calls == 0 {
		t.Error("expected the fail2ban checker to be consulted before blocking")
	}
	if fw.blockCalls != 0 {
		t.Errorf("expected no firewall.Block call for an IP fail2ban already banned, got %d", fw.blockCalls)
	}
	off, ok, _ := st.GetOffender(ip)
	if !ok || !off.Blocked {
		t.Error("expected the offender to still be marked Blocked=true, even though our own rule was skipped")
	}
	if !hasTag(*logs, "block") {
		t.Errorf("expected a 'block' log line noting the skip, got logs: %v", *logs)
	}
}

func TestAgent_Enforcing_BlocksNormally_WhenFail2banHasNotBannedIP(t *testing.T) {
	a, _, fw, _ := newTestAgent(t, true)
	ip := mustAddr(t, "203.0.113.44")
	a.Fail2ban = &fakeFail2ban{banned: map[string]bool{}}

	for i := 0; i < 4; i++ {
		a.handleEvent(context.Background(), sshEvent(ip))
	}

	if fw.blockCalls != 1 {
		t.Errorf("expected the normal firewall.Block call when fail2ban hasn't banned the IP, got %d", fw.blockCalls)
	}
}

func TestAgent_Enforcing_NilFail2banChecker_BlocksNormally(t *testing.T) {
	a, _, fw, _ := newTestAgent(t, true)
	ip := mustAddr(t, "203.0.113.44")
	// a.Fail2ban left nil — must not panic and must behave exactly as
	// before this check existed.

	for i := 0; i < 4; i++ {
		a.handleEvent(context.Background(), sshEvent(ip))
	}

	if fw.blockCalls != 1 {
		t.Errorf("expected a normal firewall.Block call with no Fail2ban checker set, got %d", fw.blockCalls)
	}
}

func TestAgent_ReconcileState_PicksUpEnforceOnFromDisk(t *testing.T) {
	a, _, fw, logs := newTestAgent(t, false)

	// A separate `agent enforce --on` invocation writes this.
	if err := SaveState(a.Config.DataDir, State{Enforcing: true}); err != nil {
		t.Fatal(err)
	}

	a.reconcileState(context.Background())

	if !a.Config.Enforce {
		t.Error("expected Config.Enforce to flip to true after reconcileState")
	}
	if fw.initCalls != 1 {
		t.Errorf("expected firewall.Init to be called once when turning enforcement on, got %d", fw.initCalls)
	}
	if !hasTag(*logs, "mode") {
		t.Errorf("expected a 'mode' log line announcing enforcement turned on, got: %v", *logs)
	}
}

func TestAgent_ReconcileState_PicksUpEnforceOffFromDisk(t *testing.T) {
	a, _, _, logs := newTestAgent(t, true)

	if err := SaveState(a.Config.DataDir, State{Enforcing: false}); err != nil {
		t.Fatal(err)
	}

	a.reconcileState(context.Background())

	if a.Config.Enforce {
		t.Error("expected Config.Enforce to flip to false after reconcileState")
	}
	if !hasTag(*logs, "mode") {
		t.Errorf("expected a 'mode' log line announcing enforcement turned off, got: %v", *logs)
	}
}

func TestAgent_HandleEvent_EmitsSeenLineForEveryEvent(t *testing.T) {
	a, _, _, logs := newTestAgent(t, false)
	ip := mustAddr(t, "203.0.113.44")

	// Below block-eligible threshold — must still get a "seen" line;
	// "seen" is not gated on the block decision at all.
	a.handleEvent(context.Background(), sshEvent(ip))

	if !hasTag(*logs, "seen") {
		t.Errorf("expected a 'seen' log line for a sub-threshold event, got: %v", *logs)
	}
	found := false
	for _, l := range *logs {
		if strings.Contains(l, ip.String()) && strings.Contains(l, "fails/60s") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected the seen line to include the IP and a fails/60s rate, got: %v", *logs)
	}
}

func TestAgent_HandleEvent_SeenLineRateIncreasesWithRepeatedEvents(t *testing.T) {
	a, _, _, logs := newTestAgent(t, false)
	ip := mustAddr(t, "203.0.113.44")

	for i := 0; i < 3; i++ {
		a.handleEvent(context.Background(), sshEvent(ip))
	}

	if !containsSubstring(*logs, "3 fails/60s") {
		t.Errorf("expected the 3rd seen line to report '3 fails/60s', got: %v", *logs)
	}
}

func containsSubstring(lines []string, substr string) bool {
	for _, l := range lines {
		if strings.Contains(l, substr) {
			return true
		}
	}
	return false
}

func TestAgent_SendHeartbeat_Success_NoLog(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/heartbeat" {
			t.Errorf("unexpected path %q", r.URL.Path)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()

	a, _, _, logs := newTestAgent(t, false)
	u := NewUploader(nil, Enrollment{ServerURL: ts.URL, Token: "t"})
	u.Client = ts.Client()
	a.Uploader = u

	a.sendHeartbeat(context.Background())

	if len(*logs) != 0 {
		t.Errorf("expected a successful heartbeat to log nothing, got: %v", *logs)
	}
}

func TestAgent_SendHeartbeat_FailureLogsWarn(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ts.Close()

	a, _, _, logs := newTestAgent(t, false)
	u := NewUploader(nil, Enrollment{ServerURL: ts.URL, Token: "t"})
	u.Client = ts.Client()
	a.Uploader = u

	a.sendHeartbeat(context.Background())

	if !hasTag(*logs, "warn") {
		t.Errorf("expected a 'warn' log line on heartbeat failure, got: %v", *logs)
	}
}

func TestAgent_SendFirewallStatus_Success_ReportsBackendAndBlockedIPs(t *testing.T) {
	var gotPath string
	var gotBody firewallStatusPayload
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode request body: %v", err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()

	a, _, fw, logs := newTestAgent(t, true)
	fw.blocked = []firewall.Target{{Addr: netip.MustParsePrefix("203.0.113.44/32")}}
	fw.statusText = "table inet breachharbor { ... }"
	u := NewUploader(nil, Enrollment{ServerURL: ts.URL, Token: "t"})
	u.Client = ts.Client()
	a.Uploader = u

	a.sendFirewallStatus(context.Background())

	if len(*logs) != 0 {
		t.Errorf("expected a successful firewall status upload to log nothing, got: %v", *logs)
	}
	if gotPath != "/v1/firewall-status" {
		t.Errorf("path = %q, want /v1/firewall-status", gotPath)
	}
	if gotBody.Backend != "fake" {
		t.Errorf("Backend = %q, want fake", gotBody.Backend)
	}
	if !gotBody.Enforcing {
		t.Error("expected Enforcing to be true (agent configured with enforce=true)")
	}
	if len(gotBody.BlockedIPs) != 1 || gotBody.BlockedIPs[0] != "203.0.113.44" {
		t.Errorf("BlockedIPs = %v, want [203.0.113.44]", gotBody.BlockedIPs)
	}
	if gotBody.Config != fw.statusText {
		t.Errorf("Config = %q, want %q", gotBody.Config, fw.statusText)
	}
}

// TestAgent_SendFirewallStatus_ListErrorStillReports is a regression
// guard for the bug where a List failure (typically because no real
// firewall backend was detected — a.Firewall is the "none" stand-in)
// caused sendFirewallStatus to return before ever calling the server,
// leaving the dashboard's collector card blank forever instead of
// showing "no backend detected."
func TestAgent_SendFirewallStatus_ListErrorStillReports(t *testing.T) {
	var gotBody firewallStatusPayload
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()

	a, _, fw, logs := newTestAgent(t, false)
	fw.listErr = fmt.Errorf("no usable firewall backend found")
	fw.statusErr = fmt.Errorf("no usable firewall backend found")
	u := NewUploader(nil, Enrollment{ServerURL: ts.URL, Token: "t"})
	u.Client = ts.Client()
	a.Uploader = u

	a.sendFirewallStatus(context.Background())

	if !hasTag(*logs, "warn") {
		t.Errorf("expected a 'warn' log line for the List/Status failure, got: %v", *logs)
	}
	if gotBody.Backend != "fake" {
		t.Errorf("expected the report to still be sent with Backend = %q, got %q", "fake", gotBody.Backend)
	}
	if len(gotBody.BlockedIPs) != 0 {
		t.Errorf("BlockedIPs = %v, want none when List failed", gotBody.BlockedIPs)
	}
	if gotBody.Config != "" {
		t.Errorf("Config = %q, want empty when Status failed", gotBody.Config)
	}
}

func TestAgent_SendFirewallStatus_FailureLogsWarn(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ts.Close()

	a, _, _, logs := newTestAgent(t, false)
	u := NewUploader(nil, Enrollment{ServerURL: ts.URL, Token: "t"})
	u.Client = ts.Client()
	a.Uploader = u

	a.sendFirewallStatus(context.Background())

	if !hasTag(*logs, "warn") {
		t.Errorf("expected a 'warn' log line on firewall status upload failure, got: %v", *logs)
	}
}

func TestAgent_TotalCounters_TrackSeenFlaggedBlocked(t *testing.T) {
	a, _, _, _ := newTestAgent(t, true)
	ip := mustAddr(t, "203.0.113.44")

	for i := 0; i < 6; i++ { // 6 x +15 = 90 >= threshold 50, crosses once
		a.handleEvent(context.Background(), sshEvent(ip))
	}

	if a.totalSeen != 6 {
		t.Errorf("totalSeen = %d, want 6", a.totalSeen)
	}
	if a.totalFlagged != 1 {
		t.Errorf("totalFlagged = %d, want 1 (only the crossing event, sticky after)", a.totalFlagged)
	}
	if a.totalBlocked != 1 {
		t.Errorf("totalBlocked = %d, want 1", a.totalBlocked)
	}
}

func TestAgent_EmitSummary_ReportsCountsWithThousandsSeparator(t *testing.T) {
	a, _, _, logs := newTestAgent(t, false)
	a.totalSeen = 1284
	a.totalFlagged = 6
	a.totalBlocked = 0

	a.emitSummary(time.Now())

	if !containsSubstring(*logs, "1,284 seen / 6 flagged / 0 blocked") {
		t.Errorf("expected a formatted summary line, got: %v", *logs)
	}
}

func TestFormatCount_ThousandsSeparators(t *testing.T) {
	cases := map[int]string{0: "0", 5: "5", 999: "999", 1000: "1,000", 1284: "1,284", 1234567: "1,234,567", -1234: "-1,234"}
	for n, want := range cases {
		if got := formatCount(n); got != want {
			t.Errorf("formatCount(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestEmitReadyAndMode_DryRun(t *testing.T) {
	a, _, _, logs := newTestAgent(t, false)
	a.Sources = nil // exercise the "no sources detected" branch separately below

	a.emitReadyAndMode(time.Now(), State{DryRunUntil: time.Now().Add(2 * time.Hour)})

	if !hasTag(*logs, "ready") {
		t.Errorf("expected a 'ready' log line, got: %v", *logs)
	}
	if !hasTag(*logs, "mode") {
		t.Errorf("expected a 'mode' log line, got: %v", *logs)
	}
	if !containsSubstring(*logs, "no log sources detected") {
		t.Errorf("expected the ready line to flag zero detected sources, got: %v", *logs)
	}
	if !containsSubstring(*logs, "observe") {
		t.Errorf("expected the mode line to say 'observe' in dry run, got: %v", *logs)
	}
}

func TestEmitReadyAndMode_Enforcing(t *testing.T) {
	a, _, _, logs := newTestAgent(t, true)

	a.emitReadyAndMode(time.Now(), State{})

	if !containsSubstring(*logs, "enforce") {
		t.Errorf("expected the mode line to say 'enforce' when Config.Enforce is true, got: %v", *logs)
	}
}

func TestState_LoadState_FreshDataDir_DefaultsTo24hDryRun(t *testing.T) {
	dir := t.TempDir()
	s, err := LoadState(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.Enforcing {
		t.Error("expected a fresh state to start not-enforcing")
	}
	gotDuration := s.DryRunUntil.Sub(s.StartedAt)
	if gotDuration < DefaultDryRunDuration-time.Second || gotDuration > DefaultDryRunDuration+time.Second {
		t.Errorf("DryRunUntil - StartedAt = %s, want ~%s", gotDuration, DefaultDryRunDuration)
	}
}

func TestState_SaveLoad_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Truncate(time.Second)
	want := State{StartedAt: now, DryRunUntil: now.Add(time.Hour), Enforcing: true, EnforcingSince: &now, PID: 1234}
	if err := SaveState(dir, want); err != nil {
		t.Fatal(err)
	}
	got, err := LoadState(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Enforcing || got.PID != 1234 {
		t.Errorf("got %+v, want Enforcing=true PID=1234", got)
	}
	if got.EnforcingSince == nil || !got.EnforcingSince.Equal(now) {
		t.Errorf("EnforcingSince = %v, want %v", got.EnforcingSince, now)
	}
}

func TestAgent_FlaggedInDryRun_BlockedOnceEnforcing(t *testing.T) {
	a, _, fw, _ := newTestAgent(t, false)
	ip := mustAddr(t, "203.0.113.44")
	for i := 0; i < 5; i++ {
		a.handleEvent(context.Background(), sshEvent(ip))
	}
	a.Config.Enforce = true
	a.handleEvent(context.Background(), sshEvent(ip))
	if fw.blockCalls != 1 {
		t.Errorf("blockCalls = %d, want 1 on the first event after enforcing", fw.blockCalls)
	}
}

func TestAgent_SyncFirewall_RestoresOnlyMissingOwnBlocks(t *testing.T) {
	a, st, fw, _ := newTestAgent(t, true)
	now := time.Now()
	live, lost, f2b := mustAddr(t, "203.0.113.1"), mustAddr(t, "203.0.113.2"), mustAddr(t, "203.0.113.3")
	for _, o := range []store.Offender{
		{IP: live, Blocked: true, BlockedAt: &now},
		{IP: lost, Blocked: true, BlockedAt: &now},
		{IP: f2b, Blocked: true, BlockedAt: &now, ViaFail2ban: true},
		{IP: mustAddr(t, "203.0.113.4")},
	} {
		if err := st.PutOffender(o); err != nil {
			t.Fatal(err)
		}
	}
	fw.blocked = []firewall.Target{{Addr: netip.PrefixFrom(live, 32)}}
	if err := a.syncFirewall(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fw.blocked) != 2 || fw.blocked[1].Addr.Addr() != lost {
		t.Errorf("blocked = %v, want only %s restored", fw.blocked, lost)
	}
}

func TestAgent_Flush_ForgetsBlocksThenBlocksAgain(t *testing.T) {
	a, st, fw, _ := newTestAgent(t, true)
	ctx := context.Background()
	if err := SaveState(a.Config.DataDir, State{Enforcing: true}); err != nil {
		t.Fatal(err)
	}
	ip := mustAddr(t, "203.0.113.44")
	attack := func(n int) {
		for i := 0; i < n; i++ {
			a.handleEvent(ctx, sshEvent(ip))
		}
	}
	attack(4)

	fw.blocked = nil
	if err := RecordFlush(a.Config.DataDir, time.Now()); err != nil {
		t.Fatal(err)
	}
	a.reconcileState(ctx)
	if off, _, _ := st.GetOffender(ip); off.Blocked || len(fw.blocked) != 0 {
		t.Fatalf("flushed address came back: offender=%+v firewall=%v", off, fw.blocked)
	}
	if fw.initCalls == 0 {
		t.Error("expected the firewall table to be recreated after a flush")
	}
	attack(1)
	if len(fw.blocked) != 0 {
		t.Error("one failure after a flush must not re-block")
	}
	attack(3)
	if len(fw.blocked) != 1 {
		t.Errorf("a renewed attack must be blocked again, got %v", fw.blocked)
	}
}
