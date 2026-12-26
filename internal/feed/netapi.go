package feed

import (
	"context"
	"fmt"
)

const netapiCompromisedURL = "https://netapi.com/api2/netapi-compromised-ips.txt"

// NetAPI fetches NetAPI's compromised-IPs list: IPv4 addresses that
// attacked NetAPI's honeypot sensors in the last 48 hours (brute force,
// exploit attempts, secret scanning). Rebuilt hourly, no API key, CC BY
// 4.0 (https://netapi.com/compromised-ips/). Unlike the network-level
// feeds, these are individual active attackers, so every entry is a /32.
//
// It is wired into the agent only, not the server's published
// blocklist: a feed match only marks an IP the agent has already seen
// in its own logs, so a list this large and fast-changing never turns
// into tens of thousands of firewall rules on enrolled agents.
type NetAPI struct {
	// URL overrides the real endpoint; tests point this at an
	// httptest.Server. Empty uses netapiCompromisedURL.
	URL string
}

func NewNetAPI() *NetAPI { return &NetAPI{} }

func (p *NetAPI) Name() string { return "netapi" }

func (p *NetAPI) RequiresKey() (needed, configured bool) { return false, true }

func (p *NetAPI) Fetch(ctx context.Context) ([]Entry, error) {
	url := p.URL
	if url == "" {
		url = netapiCompromisedURL
	}
	data, err := fetchURL(ctx, url, defaultFetchTimeout)
	if err != nil {
		return nil, fmt.Errorf("netapi: %w", err)
	}
	// One IP per line with optional '#' comments: the same shape as a
	// FireHOL netset, so reuse that parser and relabel the entries.
	entries := parseFireholNetset(data)
	for i := range entries {
		entries[i].Reason = "netapi honeypot attacker (48h)"
		entries[i].Provider = "netapi"
	}
	return entries, nil
}
