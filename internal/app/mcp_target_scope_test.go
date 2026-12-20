package app

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"go.uber.org/zap"

	"csai/internal/authctx"
	"csai/internal/database"
	"csai/internal/mcp"
	"csai/internal/project"
)

// The MCP tool authorizer must enforce the bound project's target scope before
// permission checks: exclude rules always, strict target allowlists when enabled.
func TestMCPToolAuthorizerEnforcesProjectTargetScope(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "scope-authz.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	user, err := db.CreateRBACUser("scope-user", "Scope User", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	proj, err := db.CreateProject(&database.Project{
		Name:      "scoped",
		Status:    "active",
		ScopeJSON: `{"targets":["example.com"],"exclude":["10.0.0.0/24","internal.corp"]}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("scoped chat", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}

	principal := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, map[string]bool{"mcp:write": true})
	ctx := authctx.WithPrincipal(context.Background(), principal)
	ctx = mcp.WithMCPConversationID(ctx, conv.ID) // project resolved through the conversation
	authorize := mcpToolAuthorizer(db)

	isScope := func(err error) bool {
		var v *project.ScopeViolation
		return errors.As(err, &v)
	}

	for _, blocked := range []map[string]interface{}{
		{"target": "10.0.0.5"},
		{"url": "https://internal.corp/admin"},
		{"command": "nmap -sV 10.0.0.9"},
	} {
		if err := authorize(ctx, "nmap_scan", blocked); !isScope(err) {
			t.Fatalf("excluded target %v was not blocked by scope: %v", blocked, err)
		}
	}

	// Not excluded and strict mode off: scope must not be the reason for any refusal.
	if err := authorize(ctx, "nmap_scan", map[string]interface{}{"target": "other.example.net"}); isScope(err) {
		t.Fatalf("non-excluded target blocked by scope without strict mode: %v", err)
	}
	// Local metadata tools bypass host checks entirely.
	if err := authorize(ctx, "read_file", map[string]interface{}{"path": "/reports/10.0.0.5.txt"}); isScope(err) {
		t.Fatalf("local tool blocked by scope: %v", err)
	}

	// Strict allowlist: only listed targets pass.
	proj.ScopeJSON = `{"targets":["example.com"],"exclude":["10.0.0.0/24"],"strict_targets":true}`
	if err := db.UpdateProject(proj); err != nil {
		t.Fatal(err)
	}
	if err := authorize(ctx, "nmap_scan", map[string]interface{}{"target": "other.example.net"}); !isScope(err) {
		t.Fatalf("target outside allowlist was not blocked in strict mode: %v", err)
	}
	if err := authorize(ctx, "nmap_scan", map[string]interface{}{"target": "example.com"}); isScope(err) {
		t.Fatalf("allowlisted target blocked by scope: %v", err)
	}

	// Without a bound project the guard is a no-op.
	bare := authctx.WithPrincipal(context.Background(), principal)
	if err := authorize(bare, "nmap_scan", map[string]interface{}{"target": "10.0.0.5"}); isScope(err) {
		t.Fatalf("scope enforced without a project: %v", err)
	}
}
