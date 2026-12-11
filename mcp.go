package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// `hekim mcp` is a Model Context Protocol server on stdin/stdout, so an AI
// assistant or agent can ask Hekim questions. It is read-only on purpose:
// agents can see reports, scan and check post-quantum status, but they can
// not patch, apply mitigations or change anything. A person does that.

type rpcReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations,omitempty"`
}

var noArgs = map[string]any{"type": "object", "properties": map[string]any{}}
var readOnly = map[string]any{"readOnlyHint": true, "destructiveHint": false}

func mcpTools() []mcpTool {
	return []mcpTool{
		{"hekim_status", "Last Hekim report for this server: open items, grade, exploited CVEs still open, reboot needed, time to fix.", noArgs, readOnly},
		{"hekim_scan", "Run a fresh read-only scan: which critical or exploited CVEs touch packages installed on this server, and which security updates wait. Changes nothing.", noArgs, readOnly},
		{"hekim_pq", "Check whether services listening on this server offer post-quantum key exchange (TLS with ML-KEM, SSH with mlkem768x25519 or sntrup761x25519).", noArgs, readOnly},
		{"hekim_mitigations", "List the mitigation rules installed on this server and which are in place. Read-only; applying one is left to a person.", noArgs, readOnly},
	}
}

func mcpServe(c Config, in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	enc := json.NewEncoder(out)
	reply := func(id json.RawMessage, result any, rerr map[string]any) {
		m := map[string]any{"jsonrpc": "2.0", "id": id}
		if rerr != nil {
			m["error"] = rerr
		} else {
			m["result"] = result
		}
		_ = enc.Encode(m)
	}
	for sc.Scan() {
		var r rpcReq
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			reply(json.RawMessage("null"), nil, map[string]any{"code": -32700, "message": "parse error"})
			continue
		}
		if len(r.ID) == 0 { // notification
			continue
		}
		switch r.Method {
		case "initialize":
			pv := "2025-06-18"
			var p struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			if json.Unmarshal(r.Params, &p) == nil && p.ProtocolVersion != "" {
				pv = p.ProtocolVersion
			}
			reply(r.ID, map[string]any{
				"protocolVersion": pv,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "hekim", "version": version},
				"instructions":    "Hekim reports which critical and exploited CVEs affect this Linux server. All tools are read-only. Never claim a server is safe from a single scan; report what Hekim found and what it could not determine.",
			}, nil)
		case "ping":
			reply(r.ID, map[string]any{}, nil)
		case "tools/list":
			reply(r.ID, map[string]any{"tools": mcpTools()}, nil)
		case "tools/call":
			var p struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(r.Params, &p)
			text, err := mcpCall(c, p.Name)
			if err != nil {
				reply(r.ID, map[string]any{"content": []any{map[string]any{"type": "text", "text": err.Error()}}, "isError": true}, nil)
				continue
			}
			reply(r.ID, map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}}, nil)
		default:
			reply(r.ID, nil, map[string]any{"code": -32601, "message": "method not found: " + r.Method})
		}
	}
	return sc.Err()
}

func mcpCall(c Config, name string) (string, error) {
	switch name {
	case "hekim_status":
		b, err := os.ReadFile(filepath.Join(c.StateDir, "report.json"))
		if err != nil {
			return "", fmt.Errorf("no report yet; Hekim has not run on this server")
		}
		return string(b), nil
	case "hekim_scan":
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		sc := c
		sc.ScanOnly, sc.JSON = true, true
		r, _ := scanReport(ctx, sc)
		b, _ := json.MarshalIndent(r, "", "  ")
		return string(b), nil
	case "hekim_pq":
		b, _ := json.MarshalIndent(pqCheckAll(3*time.Second), "", "  ")
		return string(b), nil
	case "hekim_mitigations":
		rules, problems := loadRules(c.MitigationsDir)
		st := loadState(c.StateDir)
		type row struct {
			Name, Action, Describe string
			CVEs, Packages         []string
			InPlace                bool
		}
		var rows []row
		for _, r := range rules {
			_, in := st.Applied[r.Name]
			rows = append(rows, row{r.Name, r.Action, r.describe(), r.CVEs, r.Packages, in})
		}
		b, _ := json.MarshalIndent(map[string]any{"mode": c.Mitigations, "rules": rows, "problems": problems}, "", "  ")
		return string(b), nil
	}
	return "", fmt.Errorf("unknown tool %q", name)
}
