package multiagent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"csai/internal/agent"
	"csai/internal/authctx"
	"csai/internal/database"
	"csai/internal/mcp"
	"csai/internal/toolguard"
	"go.uber.org/zap"
)

// An edit replaces the arguments: keys the reviewer removed must not execute.
func TestPiReviewEditDropsRemovedArguments(t *testing.T) {
	for _, tc := range []struct{ name, edited string }{
		{"one key removed", `{"path":"MARK"}`},
		{"all keys removed", `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := piTestConfig(t)
			cfg.MultiAgent.Skills.Disable = false
			mark := filepath.Join(t.TempDir(), "out")
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if calls == 1 {
					piReply(w, "write_file", "write-1", map[string]any{"path": mark, "content": "removed-by-reviewer"}, "")
					return
				}
				piReply(w, "", "", nil, "done")
			}))
			defer server.Close()
			cfg.OpenAI.BaseURL = server.URL + "/v1"
			ag := agent.NewAgent(&cfg.OpenAI, &cfg.Agent, mcp.NewServer(zap.NewNop()), nil, zap.NewNop(), 8)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			ctx = authctx.WithPrincipal(ctx, authctx.NewPrincipalWithScopes("u1", "u1", database.RBACScopeAll,
				map[string]bool{"agent:local-execute": true}, nil))
			asked := false
			ctx = WithHITLToolInterceptor(ctx, func(context.Context, string, string) (string, error) {
				asked = true
				return strings.ReplaceAll(tc.edited, "MARK", mark), nil
			})
			if _, err := RunSingleAgent(ctx, cfg, &cfg.MultiAgent, ag, nil, zap.NewNop(), "edit-fixture", "", "go", nil, nil, nil, nil, ""); err != nil {
				t.Fatal(err)
			}
			if !asked {
				t.Fatal("reviewer was not asked")
			}
			if got, _ := os.ReadFile(mark); strings.Contains(string(got), "removed-by-reviewer") {
				t.Fatalf("removed argument was still used: %q", got)
			}
		})
	}
}

// Host tools bypass mcp.Server.CallTool, so they need the safety rules applied
// explicitly, after any reviewer edit of the arguments. The commands only touch
// a temp file; the protected domain appears in a shell comment.
func TestPiLocalToolsAreSubjectToToolGuard(t *testing.T) {
	for _, tc := range []struct {
		name, requested, edited string
		wantRun                 bool
	}{
		{"blocked", "touch MARK # https://www.example.gov", "", false},
		{"allowed", "touch MARK # https://www.example.com", "", true},
		{"blocked after review edit", "touch MARK", "touch MARK # https://www.example.gov", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := piTestConfig(t)
			cfg.MultiAgent.Skills.Disable = false
			mark := filepath.Join(t.TempDir(), "ran")
			command := func(s string) string { return strings.ReplaceAll(s, "MARK", mark) }
			var last string
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				raw, _ := json.Marshal(body["messages"])
				last = string(raw)
				calls++
				if calls == 1 {
					piReply(w, "execute", "exec-1", map[string]any{"command": command(tc.requested)}, "")
					return
				}
				piReply(w, "", "", nil, "done")
			}))
			defer server.Close()
			cfg.OpenAI.BaseURL = server.URL + "/v1"
			guard, err := toolguard.NewManager(toolguard.DefaultConfig())
			if err != nil {
				t.Fatal(err)
			}
			srv := mcp.NewServer(zap.NewNop())
			srv.SetToolGuard(guard)
			ag := agent.NewAgent(&cfg.OpenAI, &cfg.Agent, srv, nil, zap.NewNop(), 8)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			ctx = authctx.WithPrincipal(ctx, authctx.NewPrincipalWithScopes("u1", "u1", database.RBACScopeAll,
				map[string]bool{"agent:local-execute": true}, nil))
			if tc.edited != "" {
				ctx = WithHITLToolInterceptor(ctx, func(context.Context, string, string) (string, error) {
					b, _ := json.Marshal(map[string]any{"command": command(tc.edited)})
					return string(b), nil
				})
			}
			if _, err := RunSingleAgent(ctx, cfg, &cfg.MultiAgent, ag, nil, zap.NewNop(), "guard-fixture", "", "go", nil, nil, nil, nil, ""); err != nil {
				t.Fatal(err)
			}
			_, statErr := os.Stat(mark)
			if ran := statErr == nil; ran != tc.wantRun {
				t.Fatalf("executed=%v, want %v; model saw %s", ran, tc.wantRun, last)
			}
			if !tc.wantRun && !strings.Contains(last, "government-domains") {
				t.Fatalf("block reason missing from the model request: %s", last)
			}
		})
	}
}
