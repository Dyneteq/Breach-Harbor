package feed

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

const netapiFixture = "# netapi compromised ips\n203.0.113.5\n\n198.51.100.9\nnot-an-ip\n"

func TestNetAPI_Fetch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(netapiFixture))
	}))
	defer srv.Close()

	p := &NetAPI{URL: srv.URL}
	entries, err := p.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2: %+v", len(entries), entries)
	}
	for _, e := range entries {
		if e.Prefix.Bits() != 32 {
			t.Errorf("expected an exact /32, got %s", e.Prefix)
		}
		if e.Provider != "netapi" {
			t.Errorf("Provider = %q, want netapi", e.Provider)
		}
		if e.Reason != "netapi honeypot attacker (48h)" {
			t.Errorf("Reason = %q", e.Reason)
		}
	}
	if !entries[0].Prefix.Contains(netip.MustParseAddr("203.0.113.5")) {
		t.Errorf("listed address not covered: %s", entries[0].Prefix)
	}
	for _, e := range entries {
		if e.Prefix.Contains(netip.MustParseAddr("8.8.8.8")) {
			t.Errorf("unlisted 8.8.8.8 covered by %s", e.Prefix)
		}
	}
}

func TestNetAPI_FetchError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	if _, err := (&NetAPI{URL: srv.URL}).Fetch(context.Background()); err == nil {
		t.Fatal("expected an error on a non-200 response")
	}
}
