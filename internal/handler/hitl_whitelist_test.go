package handler

import "testing"

func TestHITLBuiltInWhitelistRequiresApprovalForWriteFile(t *testing.T) {
	h := &AgentHandler{}
	req := h.hitlRequestWithMergedConfigWhitelist(&HITLRequest{
		Enabled: true,
		Mode:    "approval",
	})

	manager := NewHITLManager(nil, nil)
	manager.ActivateConversation("conversation-1", req)

	if !manager.NeedsToolApproval("conversation-1", "write_file") {
		t.Fatal("write_file must require approval")
	}
	if !manager.NeedsToolApproval("conversation-1", "exec") {
		t.Fatal("non-exempt tools should still require approval")
	}
}
