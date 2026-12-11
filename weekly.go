package main

import (
	"context"
	"fmt"
	"html"
	"os"
	"sort"
	"strings"
	"time"
)

// `hekim weekly --html FILE` builds a public page: critical and exploited
// CVEs from the last days that hit software shipped by Linux
// distributions. The GitHub Pages workflow runs it every week.

// linuxish says whether an advisory names software a Linux distribution
// ships: a known alias, an OS package ecosystem, or "linux" in a name.
func linuxish(a Advisory) bool {
	for _, p := range a.Products {
		n := norm(p)
		if _, ok := aliases[n]; ok {
			return true
		}
		if i := strings.LastIndex(n, "-"); i > 0 {
			if _, ok := aliases[n[i+1:]]; ok {
				return true
			}
		}
		if strings.Contains(n, "linux") || strings.Contains(n, "gnu") || strings.Contains(n, "debian") ||
			strings.Contains(n, "red-hat") || strings.Contains(n, "ubuntu") || strings.Contains(n, "suse") {
			return true
		}
	}
	return false
}

func weeklyCmd(c Config, out string, days int) int {
	if days < 1 {
		days = 7
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	key, _ := readSecret(c.CveNowKeyFile)
	if k := os.Getenv("CVENOW_API_KEY"); k != "" {
		key = k
	}
	since := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	cnSince := since
	if key == "" && time.Since(cnSince) > 71*time.Hour {
		cnSince = time.Now().Add(-71 * time.Hour)
	}
	hc := newHTTP(c.HTTPTimeout, c.RequirePQ)
	byID := map[string]Advisory{}
	var errs []string
	if a, err := fetchKEV(ctx, hc, c.KEVURL, since); err == nil {
		for _, x := range a {
			byID[x.ID] = x
		}
	} else {
		errs = append(errs, "CISA KEV: "+err.Error())
	}
	if a, err := fetchCveNow(ctx, hc, c.CveNowURL, key, cnSince, c.MinCVSS); err == nil {
		for _, x := range a {
			if old, ok := byID[x.ID]; ok {
				x.KEV = x.KEV || old.KEV
				if x.Action == "" {
					x.Action = old.Action
				}
				x.Products = uniq(append(x.Products, old.Products...))
			}
			byID[x.ID] = x
		}
	} else {
		errs = append(errs, "cve.now: "+err.Error())
	}
	if len(byID) == 0 && len(errs) > 0 {
		logf("%s", strings.Join(errs, "; "))
		return 1
	}
	var list []Advisory
	for _, a := range byID {
		if linuxish(a) {
			list = append(list, a)
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].KEV != list[j].KEV {
			return list[i].KEV
		}
		return list[i].ID > list[j].ID
	})
	page := weeklyHTML(list, days, errs)
	if out == "" || out == "-" {
		fmt.Print(page)
		return 0
	}
	if err := os.WriteFile(out, []byte(page), 0o644); err != nil {
		logf("%v", err)
		return 1
	}
	fmt.Printf("wrote %s (%d entries)\n", out, len(list))
	return 0
}

func weeklyHTML(list []Advisory, days int, errs []string) string {
	var b strings.Builder
	now := time.Now().UTC()
	fmt.Fprintf(&b, `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Exploited on Linux this week · Hekim</title>
<meta name="description" content="Critical and actively exploited vulnerabilities in software that Linux distributions ship, from the last %d days. Updated weekly by Hekim.">
<style>%s .kev{background:#fde8e6;color:#a8322a}.cr{background:#fff3dc;color:#8a5a00} code{background:#eef1f7;border-radius:5px;padding:1px 6px}</style></head><body><div class="wrap">`, days, reportCSS)
	fmt.Fprintf(&b, `<h1>Exploited on Linux this week</h1><p class="sub">Critical and actively exploited vulnerabilities from the last %d days in software that Linux distributions ship. Updated %s. Built by <a href="https://github.com/mhmtkcn/hekim">Hekim</a> from cve.now and the CISA KEV catalogue.</p>`, days, now.Format("2 January 2006"))
	kev := 0
	for _, a := range list {
		if a.KEV {
			kev++
		}
	}
	fmt.Fprintf(&b, `<div class="cards"><div class="card"><div class="k">Exploited in the wild</div><div class="v D">%d</div></div><div class="card"><div class="k">Critical, Linux software</div><div class="v">%d</div></div><div class="card"><div class="k">Check your server</div><div style="margin-top:6px"><code>hekim scan</code></div></div></div>`, kev, len(list))
	if len(list) == 0 {
		b.WriteString(`<div class="card">Nothing critical or exploited in Linux software this week.</div>`)
	} else {
		b.WriteString(`<table><tr><th>CVE</th><th>Status</th><th>Software</th><th>What it is</th><th>What to do</th></tr>`)
		for _, a := range list {
			tag := `<span class="tag cr">critical</span>`
			if a.KEV {
				tag = `<span class="tag kev">exploited</span>`
			}
			do := "Install your distribution's update when it ships; run <code>hekim scan</code> to see if you are affected."
			if a.Action != "" {
				do = html.EscapeString(trimTitle(a.Action)) + "."
			}
			for _, l := range a.Links {
				do += fmt.Sprintf(` <a href="%s" rel="nofollow">advisory</a>`, html.EscapeString(l))
			}
			sw := a.Products
			if len(sw) > 3 {
				sw = sw[:3]
			}
			fmt.Fprintf(&b, `<tr><td><a href="https://www.cve.org/CVERecord?id=%s">%s</a></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>`,
				html.EscapeString(a.ID), html.EscapeString(a.ID), tag, html.EscapeString(strings.Join(sw, ", ")), html.EscapeString(trimTitle(a.Title)), do)
		}
		b.WriteString(`</table>`)
	}
	if len(errs) > 0 {
		fmt.Fprintf(&b, `<p class="foot">Some sources could not be read this week: %s</p>`, html.EscapeString(strings.Join(errs, "; ")))
	}
	b.WriteString(`<p class="foot">Matching is by software name and can miss or over-include entries; your distribution's own advisories are the authority on what is fixed. Summaries come from cve.now (CC-BY 4.0) and CISA. Provided as is, without warranty.</p></div></body></html>`)
	return b.String()
}
