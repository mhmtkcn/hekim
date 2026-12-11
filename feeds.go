package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Advisory is one critical vulnerability from an outside feed, reduced to
// what we need to decide whether it touches this host.
type Advisory struct {
	ID       string
	Title    string
	Source   string // "cve.now" or "CISA KEV"
	KEV      bool   // known to be exploited in the wild
	CVSS     float64
	Products []string // product / package names to match against installed packages
	Action   string   // what CISA says to do, shown to people; never executed
	Links    []string // vendor advisories and patches from the original publisher
}

// osEcosystems are OSV ecosystem names that describe OS packages. Language
// registries (npm, PyPI ...) are skipped: their names do not map to what
// the OS package manager installs.
var osEcosystems = map[string]bool{
	"": true, "debian": true, "ubuntu": true, "alpine": true, "rocky linux": true,
	"almalinux": true, "red hat": true, "suse": true, "opensuse": true, "linux": true,
	"wolfi": true, "chainguard": true, "mageia": true, "photon os": true, "openeuler": true,
	"arch linux": true, "fedora": true, "oracle linux": true, "amazon linux": true,
}

// tlsConfig is the one place Hekim's TLS settings live. With requirePQ the
// only key exchange offered is hybrid X25519 + ML-KEM-768 over TLS 1.3, so a
// server that cannot do post-quantum key exchange fails the handshake
// instead of quietly falling back to a classical one.
func tlsConfig(serverName string, requirePQ bool) *tls.Config {
	c := &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12}
	if requirePQ {
		c.MinVersion = tls.VersionTLS13
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	return c
}

func newHTTP(timeout time.Duration, requirePQ bool) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:           http.ProxyFromEnvironment,
			TLSClientConfig: tlsConfig("", requirePQ),
		},
	}
}

func getJSON(ctx context.Context, c *http.Client, u, key string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "hekim/"+version+" (+https://github.com/mhmtkcn/hekim)")
	req.Header.Set("Accept", "application/json")
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%s: HTTP %d: %s", u, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(v)
}

// ---------- cve.now ----------

type cnEntry struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Status   string `json:"status"`
	Critical *struct {
		Value   bool     `json:"value"`
		Reasons []string `json:"reasons"`
	} `json:"critical"`
	Severity json.RawMessage `json:"severity"`
	// Flat fields on list rows (GET /api/v1/entries?since=...)
	CVSSFlat       *float64 `json:"cvss"`
	StatedSeverity string   `json:"statedSeverity"`
	KEVFlat        *bool    `json:"kev"`
	Product        string   `json:"product"`
	Exploitation   *struct {
		KEV json.RawMessage `json:"kev"`
	} `json:"exploitation"`
	Products []struct {
		Slug string `json:"slug"`
		Name string `json:"name"`
	} `json:"products"`
	Packages []struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"packages"`
	References []struct {
		URL  string `json:"url"`
		Role string `json:"role"`
	} `json:"references"`
}

type cnPage struct {
	Items      []cnEntry `json:"items"`
	Entries    []cnEntry `json:"entries"`
	NextCursor *string   `json:"next_cursor"`
}

func (e cnEntry) cvss() float64 {
	if e.CVSSFlat != nil {
		return *e.CVSSFlat
	}
	var s struct {
		CVSS float64 `json:"cvss"`
	}
	if len(e.Severity) > 0 && e.Severity[0] == '{' && json.Unmarshal(e.Severity, &s) == nil {
		return s.CVSS
	}
	return 0
}

func (e cnEntry) kev() bool {
	if e.KEVFlat != nil && *e.KEVFlat {
		return true
	}
	return e.Exploitation != nil && len(e.Exploitation.KEV) > 0 && string(e.Exploitation.KEV) != "null"
}

func (e cnEntry) hasTargets() bool { return len(e.Products)+len(e.Packages) > 0 || e.Product != "" }

func (e cnEntry) critical() bool {
	return (e.Critical != nil && e.Critical.Value) || strings.EqualFold(e.StatedSeverity, "critical")
}

func (e cnEntry) advisory() Advisory {
	a := Advisory{ID: e.ID, Title: e.Title, Source: "cve.now", KEV: e.kev(), CVSS: e.cvss()}
	if e.Product != "" {
		a.Products = append(a.Products, e.Product)
	}
	for _, p := range e.Products {
		a.Products = append(a.Products, p.Name, p.Slug)
	}
	for _, p := range e.Packages {
		if osEcosystems[strings.ToLower(strings.SplitN(p.Ecosystem, ":", 2)[0])] {
			a.Products = append(a.Products, p.Name)
		}
	}
	a.Products = uniq(a.Products)
	for _, r := range e.References {
		role := strings.ToLower(r.Role)
		if strings.HasPrefix(r.URL, "https://") && (strings.Contains(role, "patch") || strings.Contains(role, "vendor") || strings.Contains(role, "advisory") || strings.Contains(role, "fix")) {
			a.Links = append(a.Links, r.URL)
		}
	}
	if len(a.Links) > 3 {
		a.Links = a.Links[:3]
	}
	return a
}

// fetchCveNow reads every entry changed since `since` and keeps the
// critical, exploited or high-CVSS ones. The API does not combine `since`
// with filters, so filtering happens here. List rows carry kev,
// statedSeverity, cvss and product; full entries are fetched only for
// matches that name no product, up to a cap well inside the anonymous
// rate limit.
func fetchCveNow(ctx context.Context, c *http.Client, base, key string, since time.Time, minCVSS float64) ([]Advisory, error) {
	q := url.Values{}
	q.Set("since", since.UTC().Format(time.RFC3339))
	q.Set("limit", "200")
	var all []cnEntry
	cursor := ""
	for page := 0; page < 60; page++ {
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		var p cnPage
		if err := getJSON(ctx, c, base+"/api/v1/entries?"+q.Encode(), key, &p); err != nil {
			return nil, err
		}
		items := p.Items
		if len(items) == 0 {
			items = p.Entries
		}
		all = append(all, items...)
		if p.NextCursor == nil || *p.NextCursor == "" {
			break
		}
		cursor = *p.NextCursor
	}
	var out []Advisory
	details := 0
	for _, e := range all {
		if e.Status == "withdrawn" || e.Status == "merged" || !strings.HasPrefix(e.ID, "CVE-") {
			continue
		}
		if !e.critical() && !e.kev() && e.cvss() < minCVSS {
			continue
		}
		if !e.hasTargets() && details < 100 {
			details++
			var full cnEntry
			if err := getJSON(ctx, c, base+"/api/v1/entries/"+url.PathEscape(e.ID), key, &full); err == nil {
				full.KEVFlat, full.StatedSeverity = e.KEVFlat, e.StatedSeverity
				e = full
			}
			time.Sleep(300 * time.Millisecond)
		}
		out = append(out, e.advisory())
	}
	return out, nil
}

// ---------- CISA Known Exploited Vulnerabilities ----------

type kevFile struct {
	Vulnerabilities []struct {
		CVE       string `json:"cveID"`
		Vendor    string `json:"vendorProject"`
		Product   string `json:"product"`
		Name      string `json:"vulnerabilityName"`
		DateAdded string `json:"dateAdded"`
		Action    string `json:"requiredAction"`
	} `json:"vulnerabilities"`
}

func parseKEV(f kevFile, since time.Time) []Advisory {
	var out []Advisory
	day := since.UTC().Format("2006-01-02")
	for _, v := range f.Vulnerabilities {
		if v.DateAdded < day {
			continue
		}
		out = append(out, Advisory{
			ID: v.CVE, Title: v.Name, Source: "CISA KEV", KEV: true, Action: v.Action,
			Products: uniq([]string{v.Product, v.Vendor + " " + v.Product}),
		})
	}
	return out
}

func fetchKEV(ctx context.Context, c *http.Client, u string, since time.Time) ([]Advisory, error) {
	var f kevFile
	if err := getJSON(ctx, c, u, "", &f); err != nil {
		return nil, err
	}
	return parseKEV(f, since), nil
}

// ---------- matching advisories to installed packages ----------

// aliases maps common upstream product names to the package names
// distributions actually use.
var aliases = map[string][]string{
	"linux-kernel":       {"linux-image", "kernel", "kernel-core", "kernel-default", "linux", "linux-lts", "linux-virt"},
	"kernel":             {"linux-image", "kernel", "kernel-core", "kernel-default", "linux", "linux-lts", "linux-virt"},
	"glibc":              {"glibc", "libc6", "libc-bin"},
	"openssl":            {"openssl", "libssl3", "libssl1.1", "openssl-libs", "libopenssl3"},
	"xz":                 {"xz", "xz-utils", "liblzma5", "xz-libs"},
	"xz-utils":           {"xz", "xz-utils", "liblzma5", "xz-libs"},
	"curl":               {"curl", "libcurl4", "libcurl", "libcurl4t64"},
	"polkit":             {"polkit", "policykit-1", "libpolkit-gobject-1-0"},
	"openssh":            {"openssh", "openssh-server", "openssh-client", "openssh-clients"},
	"sudo":               {"sudo"},
	"systemd":            {"systemd"},
	"bind":               {"bind", "bind9", "bind-utils"},
	"exim":               {"exim4", "exim"},
	"samba":              {"samba"},
	"php":                {"php"},
	"nginx":              {"nginx"},
	"apache-http-server": {"apache2", "httpd"},
	"http-server":        {"apache2", "httpd"},
	"libxml2":            {"libxml2"},
	"zlib":               {"zlib1g", "zlib"},
}

// Words that are too generic to match a package on their own.
var stopwords = map[string]bool{
	"server": true, "client": true, "linux": true, "core": true, "common": true, "tools": true,
	"utils": true, "data": true, "library": true, "firmware": true, "web": true, "app": true,
	"agent": true, "service": true, "platform": true, "manager": true, "system": true,
}

func norm(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	r := strings.NewReplacer(" ", "-", "_", "-", "/", "-")
	return r.Replace(s)
}

// matchInstalled returns the installed packages an advisory plausibly
// touches. It is deliberately conservative: exact name, or name followed
// by "-" (openssh -> openssh-server), or a known alias.
func matchInstalled(a Advisory, installed map[string]bool, names []string) []string {
	var hits []string
	for _, p := range a.Products {
		t := norm(p)
		cands := []string{t}
		if al, ok := aliases[t]; ok {
			cands = al
		} else if i := strings.LastIndex(t, "-"); i > 0 { // "openbsd-openssh" -> "openssh"
			if al, ok := aliases[t[i+1:]]; ok {
				cands = append(cands, al...)
			}
		}
		for _, c := range cands {
			if len(c) < 3 || stopwords[c] {
				continue
			}
			if installed[c] {
				hits = append(hits, c)
			}
			for _, n := range names {
				if strings.HasPrefix(n, c+"-") && (c == "linux-image" || len(c) >= 4) {
					hits = append(hits, n)
				}
			}
		}
	}
	return uniq(hits)
}
