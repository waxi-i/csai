package handler

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"csai/internal/database"
	"go.uber.org/zap"
)

// Removing every argument is an edit, but only review_edit mode may edit.
func TestHITLEmptyEditedArguments(t *testing.T) {
	const original = `{"command":"ls"}`
	for _, tc := range []struct {
		mode   string
		edited map[string]interface{}
		want   string
	}{
		{"review_edit", map[string]interface{}{}, `{}`},
		{"review_edit", nil, original},
		{"approval", map[string]interface{}{}, original},
	} {
		db, err := database.NewDB(filepath.Join(t.TempDir(), "edit.db"), zap.NewNop())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		manager := NewHITLManager(db, zap.NewNop())
		if err := manager.EnsureSchema(); err != nil {
			t.Fatal(err)
		}
		conversation, err := db.CreateConversation("edited arguments", database.ConversationCreateMeta{})
		if err != nil {
			t.Fatal(err)
		}
		message, err := db.AddMessage(conversation.ID, "assistant", "pending", nil)
		if err != nil {
			t.Fatal(err)
		}
		manager.ActivateConversation(conversation.ID, &HITLRequest{Enabled: true, Mode: tc.mode, Reviewer: "human"})
		h := &AgentHandler{db: db, logger: zap.NewNop(), hitlManager: manager}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		got, err := h.interceptHITLForAgentTool(ctx, func(error) {}, conversation.ID, message.ID, func(kind, _ string, data interface{}) {
			if kind == "hitl_interrupt" {
				id := data.(map[string]interface{})["interruptId"].(string)
				go func() {
					if err := manager.ResolveInterrupt(id, "approve", "", tc.edited); err != nil {
						t.Error(err)
					}
				}()
			}
		}, "execute", original)
		if err != nil {
			t.Fatal(err)
		}
		if got != tc.want {
			t.Errorf("mode %s, edit %v: got %s, want %s", tc.mode, tc.edited, got, tc.want)
		}
	}
}
