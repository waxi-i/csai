package handler

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"csai/internal/database"
	"csai/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

type recordingWhitelistSaver struct{ merged []string }

func (s *recordingWhitelistSaver) MergeHitlToolWhitelistIntoConfig(add []string) error {
	s.merged = append(s.merged, add...)
	return nil
}
func (s *recordingWhitelistSaver) SetHitlToolWhitelist([]string) error { return nil }

// A session-level HITL save must not widen the process-wide approval whitelist
// unless the caller holds hitl:write with global scope.
func TestHITLConfigOnlyGlobalScopeWritesGlobalWhitelist(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := database.NewDB(filepath.Join(t.TempDir(), "scope.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	conv, err := db.CreateConversation("scope fixture", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("conversation", conv.ID, "u1"); err != nil {
		t.Fatal(err)
	}
	manager := NewHITLManager(db, zap.NewNop())
	for _, tc := range []struct {
		name       string
		session    security.Session
		wantGlobal bool
	}{
		{"own", security.Session{UserID: "u1", Scope: database.RBACScopeOwn}, false},
		{"narrower permission scope wins", security.Session{UserID: "u1", Scope: database.RBACScopeAll, PermissionScopes: map[string]string{"hitl:write": database.RBACScopeOwn}}, false},
		{"global", security.Session{UserID: "u1", Scope: database.RBACScopeAll}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			saver := &recordingWhitelistSaver{}
			h := &AgentHandler{db: db, logger: zap.NewNop(), hitlManager: manager, hitlWhitelistSaver: saver}
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPut, "/api/hitl/config", strings.NewReader(
				`{"conversationId":"`+conv.ID+`","enabled":true,"mode":"approval","sensitiveTools":["exec"]}`))
			c.Set(security.ContextSessionKey, tc.session)
			h.UpsertHITLConversationConfig(c)
			if w.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			if got := len(saver.merged) > 0; got != tc.wantGlobal {
				t.Fatalf("global write=%v, want %v", got, tc.wantGlobal)
			}
			if manager.NeedsToolApproval(conv.ID, "exec") {
				t.Fatal("the caller's own conversation whitelist should still apply")
			}
		})
	}
}
