package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReportScoreBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name      string
		items     []Item
		score     int
		grade     string
		exploited int
	}{
		{"clean", nil, 100, "A", 0},
		{"one critical update", []Item{{Kind: "available", CVE: "fixture"}}, 90, "A", 0},
		{"one failed update", []Item{{Kind: "failed"}}, 85, "B", 0},
		{"B threshold", []Item{{Kind: "failed"}, {Kind: "held", CVE: "fixture"}}, 75, "B", 0},
		{"C threshold", []Item{{Kind: "nofix", Exploited: true}, {Kind: "available", CVE: "fixture"}}, 60, "C", 1},
		{"D threshold", []Item{{Kind: "nofix", Exploited: true}, {Kind: "nofix", Exploited: true}}, 40, "D", 2},
		{"F", []Item{{Kind: "nofix", Exploited: true}, {Kind: "nofix", Exploited: true}, {Kind: "error"}}, 35, "F", 2},
		{"floor", []Item{{Kind: "nofix", Exploited: true}, {Kind: "nofix", Exploited: true}, {Kind: "nofix", Exploited: true}, {Kind: "nofix", Exploited: true}}, 0, "F", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, g, e := score(tc.items)
			if s != tc.score || g != tc.grade || e != tc.exploited {
				t.Fatalf("score = (%d, %s, %d), want (%d, %s, %d)", s, g, e, tc.score, tc.grade, tc.exploited)
			}
		})
	}
}

func TestMedianFixHours(t *testing.T) {
	if got := median(nil); got != 0 {
		t.Fatalf("empty median = %v", got)
	}
	fixes := []Fix{{Hours: 8}, {Hours: 2}, {Hours: 12}, {Hours: 4}}
	if got := median(fixes); got != 6 {
		t.Fatalf("even median = %v, want 6", got)
	}
	if fixes[0].Hours != 8 || fixes[1].Hours != 2 {
		t.Fatal("median modified the input order")
	}
}

func TestLoadReportRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	want := Report{Host: "fixture", Checked: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Score: 90, Grade: "A"}
	data, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	reports, err := loadReports([]string{path})
	if err != nil || len(reports) != 1 {
		t.Fatalf("loadReports returned %d reports, %v", len(reports), err)
	}
	got := reports[0]
	if got.Host != want.Host || got.Score != want.Score || got.Grade != want.Grade || !got.Checked.Equal(want.Checked) {
		t.Fatalf("report changed after JSON round trip: %+v", got)
	}
}

func TestReportHTMLEscapesHostSuppliedFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	bad := `"><script>alert(1)</script>`
	data, err := json.Marshal(Report{Host: "web1", Grade: "A" + bad, Version: bad, Action: bad})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	reports, err := loadReports([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	if reports[0].Grade != "F" {
		t.Fatalf("invalid grade kept as %q", reports[0].Grade)
	}
	one := reportHTML(reports)
	fleet := reportHTML(append(reports, Report{Host: "web2", Grade: "A"}))
	for _, page := range []string{one, fleet} {
		if strings.Contains(page, "<script>") {
			t.Fatal("report HTML contains unescaped host data")
		}
	}
}
