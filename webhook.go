package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Webhooks: Slack, Microsoft Teams (Workflows), Discord, PagerDuty and a
// generic JSON POST. URLs are secrets (anyone holding a Slack webhook URL
// can post to your channel), so they live in a root-only file, one per
// line, never in hekim.conf:
//
//	https://hooks.slack.com/services/...
//	https://prod-00.westus.logic.azure.com/workflows/...   (Teams)
//	https://discord.com/api/webhooks/...
//	pagerduty:<routing key>
//	https://example.com/hekim                              (generic JSON)

type hook struct {
	kind string // slack | teams | discord | pagerduty | json
	url  string
	key  string // PagerDuty routing key
}

func loadHooks(path string) ([]hook, error) {
	if path == "" {
		return nil, nil
	}
	if err := checkOwner(path); err != nil {
		return nil, fmt.Errorf("webhook_file: %v", err)
	}
	return loadHooksNoOwner(path)
}

func loadHooksNoOwner(path string) ([]hook, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var hs []hook
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if k, ok := strings.CutPrefix(l, "pagerduty:"); ok {
			hs = append(hs, hook{kind: "pagerduty", url: "https://events.pagerduty.com/v2/enqueue", key: strings.TrimSpace(k)})
			continue
		}
		u, err := url.Parse(l)
		if err != nil || u.Scheme != "https" {
			return nil, fmt.Errorf("webhook_file: only https URLs are allowed")
		}
		h := hook{kind: "json", url: l}
		host := strings.ToLower(u.Host)
		switch {
		case host == "hooks.slack.com":
			h.kind = "slack"
		case strings.HasSuffix(host, ".logic.azure.com") || strings.HasSuffix(host, ".webhook.office.com") || strings.Contains(host, "powerautomate") || strings.Contains(host, "powerplatform"):
			h.kind = "teams"
		case (host == "discord.com" || host == "discordapp.com") && strings.HasPrefix(u.Path, "/api/webhooks/"):
			h.kind = "discord"
		}
		hs = append(hs, h)
	}
	return hs, sc.Err()
}

func hookBody(h hook, r Report, text string, pending bool) ([]byte, error) {
	head := fmt.Sprintf("Hekim on %s: ", r.Host)
	if pending {
		head += fmt.Sprintf("%d item(s) need a person (grade %s, %d exploited open)", len(r.Items), r.Grade, r.Exploited)
	} else {
		head += "all clear"
	}
	switch h.kind {
	case "slack":
		return json.Marshal(map[string]any{"text": head + "\n```" + truncate(text, 3500) + "```"})
	case "discord":
		return json.Marshal(map[string]any{"content": truncate(head+"\n```"+truncate(text, 1800)+"```", 1990)})
	case "teams":
		card := map[string]any{
			"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
			"body": []any{
				map[string]any{"type": "TextBlock", "text": head, "weight": "Bolder", "wrap": true},
				map[string]any{"type": "TextBlock", "text": truncate(text, 3500), "wrap": true, "fontType": "Monospace"},
			},
		}
		return json.Marshal(map[string]any{"type": "message", "attachments": []any{map[string]any{"contentType": "application/vnd.microsoft.card.adaptive", "content": card}}})
	case "pagerduty":
		ev := map[string]any{"routing_key": h.key, "dedup_key": "hekim-" + r.Host, "event_action": "resolve"}
		if pending {
			sev := "warning"
			if r.Exploited > 0 {
				sev = "critical"
			}
			ev["event_action"] = "trigger"
			ev["payload"] = map[string]any{"summary": truncate(head, 1000), "source": r.Host, "severity": sev, "component": "hekim",
				"custom_details": map[string]any{"report": truncate(text, 10000)}}
		}
		return json.Marshal(ev)
	}
	return json.Marshal(map[string]any{"event": map[bool]string{true: "pending", false: "cleared"}[pending], "summary": head, "report": r})
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

func sendHooks(c Config, r Report, text string, pending bool) error {
	hs, err := loadHooks(c.WebhookFile)
	if err != nil || len(hs) == 0 {
		return err
	}
	if c.DryRun {
		logf("dry-run: would post to %d webhook(s)", len(hs))
		return nil
	}
	hc := newHTTP(20*time.Second, c.RequirePQ)
	var errs []string
	for _, h := range hs {
		body, err := hookBody(h, r, text, pending)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, h.url, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "hekim/"+version)
		resp, err := hc.Do(req)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s webhook: %v%s", h.kind, redact(err.Error(), h.url), pqHint(c, err)))
			continue
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			errs = append(errs, fmt.Sprintf("%s webhook: HTTP %d", h.kind, resp.StatusCode))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// redact keeps webhook URLs (which are secrets) out of logs.
func redact(s, secret string) string {
	if secret == "" {
		return s
	}
	if u, err := url.Parse(secret); err == nil {
		return strings.ReplaceAll(s, secret, u.Scheme+"://"+u.Host+"/…")
	}
	return strings.ReplaceAll(s, secret, "…")
}
