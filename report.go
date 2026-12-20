package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Report is the machine-readable result of one run or scan. It is written
// to report.json in the state directory and is what `hekim report`,
// webhooks, metrics and the MCP server read.
type Report struct {
	Host             string    `json:"host"`
	OS               string    `json:"os"`
	PackageManager   string    `json:"package_manager"`
	Version          string    `json:"hekim_version"`
	Checked          time.Time `json:"checked"`
	Action           string    `json:"action"`
	Scope            string    `json:"scope"`
	Items            []Item    `json:"items"`
	Reboot           bool      `json:"reboot_required"`
	Exploited        int       `json:"exploited_open"`
	Score            int       `json:"score"`
	Grade            string    `json:"grade"`
	MedianHoursToFix float64   `json:"median_hours_to_fix,omitempty"`
	FixesMeasured    int       `json:"fixes_measured,omitempty"`
	Mitigations      int       `json:"mitigations_active"`
	LastPatched      time.Time `json:"last_patched,omitempty"`
}

// Fix records how long a critical CVE stayed open on this host, from the
// run that first saw it to the run that found it fixed.
type Fix struct {
	CVE   string    `json:"cve"`
	Hours float64   `json:"hours"`
	At    time.Time `json:"at"`
}

// score turns open items into 0-100. It is deliberately simple so people
// can reason about it: exploited and unfixed hurts most.
func score(items []Item) (int, string, int) {
	s, exploited := 100, 0
	for _, i := range items {
		switch i.Kind {
		case "nofix":
			if i.Exploited {
				s -= 30
				exploited++
			} else {
				s -= 15
			}
		case "failed":
			s -= 15
		case "available", "held":
			if i.CVE != "" {
				s -= 10
			} else {
				s -= 3
			}
		case "reboot", "error":
			s -= 5
		}
	}
	if s < 0 {
		s = 0
	}
	g := "F"
	switch {
	case s >= 90:
		g = "A"
	case s >= 75:
		g = "B"
	case s >= 60:
		g = "C"
	case s >= 40:
		g = "D"
	}
	return s, g, exploited
}

func median(f []Fix) float64 {
	if len(f) == 0 {
		return 0
	}
	h := make([]float64, len(f))
	for i, x := range f {
		h[i] = x.Hours
	}
	sort.Float64s(h)
	if len(h)%2 == 1 {
		return h[len(h)/2]
	}
	return (h[len(h)/2-1] + h[len(h)/2]) / 2
}

func loadReports(paths []string) ([]Report, error) {
	var out []Report
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		var r Report
		if err := json.Unmarshal(b, &r); err != nil {
			return nil, fmt.Errorf("%s: %v", p, err)
		}
		// Reports come from other hosts. The grade is also used as a CSS class, so only accept A to F.
		if len(r.Grade) != 1 || !strings.Contains("ABCDF", r.Grade) {
			r.Grade = "F"
		}
		out = append(out, r)
	}
	return out, nil
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t)
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}

// ---------- badge ----------

func badgeSVG(r Report) string {
	msg := fmt.Sprintf("%d exploited open", r.Exploited)
	if r.Exploited == 0 {
		msg = "0 exploited open"
	}
	msg += " · " + r.Grade
	color := "#2e9e6b"
	switch {
	case r.Exploited > 0 || r.Grade == "F" || r.Grade == "D":
		color = "#d9534f"
	case r.Grade == "C" || r.Grade == "B":
		color = "#e8a33d"
	}
	lw, rw := 52, 7*len([]rune(msg))+14
	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="20" role="img" aria-label="hekim: %s">
<title>hekim: %s (checked %s)</title>
<rect width="%d" height="20" rx="3" fill="#555"/><rect x="%d" width="%d" height="20" rx="3" fill="%s"/><rect x="%d" width="4" height="20" fill="%s"/>
<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11" text-anchor="middle">
<text x="%d" y="14">hekim</text><text x="%d" y="14">%s</text></g></svg>
`, lw+rw, html.EscapeString(msg), html.EscapeString(msg), r.Checked.UTC().Format("2006-01-02 15:04 UTC"),
		lw+rw, lw, rw, color, lw, color, lw/2, lw+rw/2, html.EscapeString(msg))
}

// ---------- HTML report card (one host) and fleet report (many) ----------

const reportCSS = `body{font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,sans-serif;margin:0;background:#f5f7fb;color:#0b1636}
.wrap{max-width:1120px;margin:0 auto;padding:28px 24px}h1{font-size:26px;margin:0 0 4px}.sub{color:#5b6788;margin:0 0 22px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:22px}
.card{background:#fff;border:1px solid #dde3f0;border-radius:12px;padding:14px 16px}.k{font-size:12px;color:#5b6788;text-transform:uppercase;letter-spacing:.04em}
.v{font-size:28px;font-weight:700}.A,.B{color:#1f8a5b}.C{color:#b7791f}.D,.F{color:#c0392b}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #dde3f0;border-radius:12px;overflow:hidden}
td:first-child{white-space:nowrap}th,td{text-align:left;padding:9px 12px;border-bottom:1px solid #eef1f7;vertical-align:top;font-size:14px}th{background:#f0f3fa;font-size:12px;color:#5b6788;text-transform:uppercase}
.tag{display:inline-block;font-size:11px;font-weight:600;border-radius:999px;padding:1px 8px;background:#eef1f7;white-space:nowrap}
.tag.nofix,.tag.failed{background:#fde8e6;color:#a8322a}.tag.available,.tag.held,.tag.mitigation{background:#fff3dc;color:#8a5a00}.tag.mitigated{background:#e3f4ec;color:#1f6f4b}
.foot{color:#5b6788;font-size:12px;margin-top:18px}`

func itemRows(items []Item, host string) string {
	var b strings.Builder
	for _, i := range items {
		label := strings.SplitN(i.String(), ":", 2)[0]
		fmt.Fprintf(&b, "<tr>")
		if host != "" {
			fmt.Fprintf(&b, "<td>%s</td>", html.EscapeString(host))
		}
		fmt.Fprintf(&b, `<td><span class="tag %s">%s</span></td><td>%s</td><td>%s</td></tr>`,
			html.EscapeString(i.Kind), html.EscapeString(label), html.EscapeString(i.Package), html.EscapeString(i.Detail))
	}
	return b.String()
}

func reportHTML(rs []Report) string {
	var b strings.Builder
	title := "Hekim report card"
	if len(rs) > 1 {
		title = fmt.Sprintf("Hekim fleet report: %d hosts", len(rs))
	}
	fmt.Fprintf(&b, `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>%s</title><style>%s</style></head><body><div class="wrap">`, title, reportCSS)
	if len(rs) == 1 {
		r := rs[0]
		fmt.Fprintf(&b, `<h1>%s</h1><p class="sub">%s · %s · checked %s by hekim %s · action=%s</p>`,
			html.EscapeString(r.Host), html.EscapeString(r.OS), html.EscapeString(r.PackageManager), r.Checked.Format("2006-01-02 15:04 MST"), html.EscapeString(r.Version), html.EscapeString(r.Action))
		ttp := "not measured yet"
		if r.FixesMeasured > 0 {
			ttp = fmt.Sprintf("%.0f h", r.MedianHoursToFix)
		}
		fmt.Fprintf(&b, `<div class="cards"><div class="card"><div class="k">Grade</div><div class="v %s">%s · %d</div></div>
<div class="card"><div class="k">Exploited, still open</div><div class="v %s">%d</div></div>
<div class="card"><div class="k">Open items</div><div class="v">%d</div></div>
<div class="card"><div class="k">Median time to fix</div><div class="v">%s</div></div>
<div class="card"><div class="k">Reboot needed</div><div class="v">%s</div></div></div>`,
			html.EscapeString(r.Grade), html.EscapeString(r.Grade), r.Score, map[bool]string{true: "F", false: "A"}[r.Exploited > 0], r.Exploited, len(r.Items), ttp, map[bool]string{true: "yes", false: "no"}[r.Reboot])
		if len(r.Items) > 0 {
			fmt.Fprintf(&b, `<table><tr><th>Status</th><th>Package</th><th>Detail</th></tr>%s</table>`, itemRows(r.Items, ""))
		} else {
			b.WriteString(`<div class="card">Nothing needs attention on this host.</div>`)
		}
	} else {
		sort.Slice(rs, func(i, j int) bool { return rs[i].Score < rs[j].Score })
		exploited, open, reboot := 0, 0, 0
		sum := 0
		for _, r := range rs {
			exploited += r.Exploited
			open += len(r.Items)
			sum += r.Score
			if r.Reboot {
				reboot++
			}
		}
		avg := sum / len(rs)
		_, g, _ := score(nil)
		switch {
		case avg < 40:
			g = "F"
		case avg < 60:
			g = "D"
		case avg < 75:
			g = "C"
		case avg < 90:
			g = "B"
		}
		fmt.Fprintf(&b, `<h1>%s</h1><p class="sub">Generated %s. Worst hosts first.</p>`, title, time.Now().Format("2006-01-02 15:04 MST"))
		fmt.Fprintf(&b, `<div class="cards"><div class="card"><div class="k">Fleet grade</div><div class="v %s">%s · %d</div></div>
<div class="card"><div class="k">Exploited, still open</div><div class="v %s">%d</div></div>
<div class="card"><div class="k">Open items</div><div class="v">%d</div></div>
<div class="card"><div class="k">Hosts needing a reboot</div><div class="v">%d</div></div></div>`,
			g, g, avg, map[bool]string{true: "F", false: "A"}[exploited > 0], exploited, open, reboot)
		b.WriteString(`<table><tr><th>Host</th><th>Grade</th><th>Exploited open</th><th>Open items</th><th>Checked</th></tr>`)
		for _, r := range rs {
			fmt.Fprintf(&b, `<tr><td>%s</td><td class="%s"><b>%s · %d</b></td><td>%d</td><td>%d</td><td>%s</td></tr>`,
				html.EscapeString(r.Host), html.EscapeString(r.Grade), html.EscapeString(r.Grade), r.Score, r.Exploited, len(r.Items), ago(r.Checked))
		}
		b.WriteString(`</table><h2 style="font-size:18px;margin:26px 0 10px">All open items</h2><table><tr><th>Host</th><th>Status</th><th>Package</th><th>Detail</th></tr>`)
		for _, r := range rs {
			b.WriteString(itemRows(r.Items, r.Host))
		}
		b.WriteString(`</table>`)
	}
	b.WriteString(`<p class="foot">Made with <a href="https://github.com/mhmtkcn/hekim">Hekim</a>. Vulnerability data from cve.now and CISA KEV. Provided as is, without warranty.</p></div></body></html>`)
	return b.String()
}

// ---------- Prometheus textfile metrics ----------

const defaultTextfileDir = "/var/lib/node_exporter/textfile_collector"

func metricsPath(c Config) string {
	if c.MetricsFile != "" {
		return c.MetricsFile
	}
	if st, err := os.Stat(defaultTextfileDir); err == nil && st.IsDir() {
		return filepath.Join(defaultTextfileDir, "hekim.prom")
	}
	return ""
}

func metricsText(r Report) string {
	var b bytes.Buffer
	kinds := map[string]int{"failed": 0, "held": 0, "nofix": 0, "available": 0, "reboot": 0, "error": 0, "mitigation": 0, "mitigated": 0}
	for _, i := range r.Items {
		kinds[i.Kind]++
	}
	w := func(name, help, typ string) { fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ) }
	w("hekim_last_run_timestamp_seconds", "Unix time of the last Hekim run.", "gauge")
	fmt.Fprintf(&b, "hekim_last_run_timestamp_seconds %d\n", r.Checked.Unix())
	w("hekim_open_items", "Items that need a person, by kind.", "gauge")
	names := make([]string, 0, len(kinds))
	for k := range kinds {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		fmt.Fprintf(&b, "hekim_open_items{kind=%q} %d\n", k, kinds[k])
	}
	w("hekim_exploited_open", "Critical CVEs known to be exploited that are still open on this host.", "gauge")
	fmt.Fprintf(&b, "hekim_exploited_open %d\n", r.Exploited)
	w("hekim_reboot_required", "1 if installed updates wait for a reboot.", "gauge")
	fmt.Fprintf(&b, "hekim_reboot_required %d\n", map[bool]int{true: 1, false: 0}[r.Reboot])
	w("hekim_score", "Hekim score, 0 to 100.", "gauge")
	fmt.Fprintf(&b, "hekim_score %d\n", r.Score)
	w("hekim_mitigations_active", "Mitigations currently in place.", "gauge")
	fmt.Fprintf(&b, "hekim_mitigations_active %d\n", r.Mitigations)
	if r.FixesMeasured > 0 {
		w("hekim_time_to_fix_hours_median", "Median hours a critical CVE stayed open on this host.", "gauge")
		fmt.Fprintf(&b, "hekim_time_to_fix_hours_median %.1f\n", r.MedianHoursToFix)
	}
	w("hekim_info", "Hekim version and settings.", "gauge")
	fmt.Fprintf(&b, "hekim_info{version=%q,action=%q,package_manager=%q} 1\n", r.Version, r.Action, r.PackageManager)
	return b.String()
}

func writeMetrics(c Config, r Report) error {
	p := metricsPath(c)
	if p == "" || c.DryRun {
		return nil
	}
	return atomicWrite(p, []byte(metricsText(r)), 0o644)
}
