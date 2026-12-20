package agent

import (
	"encoding/json"
	"testing"
)

// Records persisted before the csai rename carry the legacy key spellings.
// They must be read, and the ledger re-emitted under the current key.
func TestParseTraceMessagesReadsLegacyTraceKeys(t *testing.T) {
	raw := `[{"role":"system","content":"ledger","extra":{"cyberstrike_model_facing_trace_version":1,` +
		`"_cyberstrike_original_user_intent_entries":["intent a","intent b"]}},` +
		`{"role":"user","content":"u","extra":{"_cyberstrike_generated_context_type":"` + PlanExecuteExecutorContext + `"}}]`

	if !IsModelFacingTraceJSON(raw) {
		t.Fatal("legacy version marker not detected")
	}
	msgs, err := ParseTraceMessages(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 2 {
		t.Fatalf("got %d messages, want 2", len(msgs))
	}
	for i, msg := range msgs {
		if !msg.ModelFacingTrace {
			t.Fatalf("message %d missing model-facing marker", i)
		}
	}
	if got := msgs[0].OriginalUserIntentEntries; len(got) != 2 || got[0] != "intent a" || got[1] != "intent b" {
		t.Fatalf("legacy intent entries not restored: %#v", got)
	}
	if msgs[1].GeneratedContextKind != PlanExecuteExecutorContext {
		t.Fatalf("legacy generated-context kind not restored: %q", msgs[1].GeneratedContextKind)
	}

	// ExtractLastUserTurnTraceJSON re-emits the ledger; it must use the current key.
	var source []map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &source); err != nil {
		t.Fatal(err)
	}
	source = append(source, map[string]interface{}{"role": "user", "content": "second turn"})
	b, _ := json.Marshal(source)
	var trimmed []map[string]interface{}
	if err := json.Unmarshal([]byte(ExtractLastUserTurnTraceJSON(string(b))), &trimmed); err != nil {
		t.Fatal(err)
	}
	// Output is the re-emitted ledger followed by the last user turn only.
	if len(trimmed) != 2 {
		t.Fatalf("expected ledger + last user turn, got %d messages", len(trimmed))
	}
	if trimmed[1]["content"] != "second turn" {
		t.Fatalf("unexpected last user turn: %v", trimmed[1])
	}
	extra, _ := trimmed[0]["extra"].(map[string]interface{})
	if _, ok := extra[OriginalUserIntentEntriesKey]; !ok {
		t.Fatalf("ledger not re-emitted under current key: %v", trimmed[0])
	}
	if _, ok := extra["_cyberstrike_original_user_intent_entries"]; ok {
		t.Fatalf("ledger still carries legacy key: %v", trimmed[0])
	}
}

// When both spellings are present the current key wins.
func TestCurrentTraceKeysTakePrecedenceOverLegacy(t *testing.T) {
	raw := `[{"role":"system","content":"s","extra":{"cyberstrike_model_facing_trace_version":1,` +
		`"_cyberstrike_original_user_intent_entries":["legacy"],` +
		`"_csai_original_user_intent_entries":["current"]}}]`
	msgs, err := ParseTraceMessages(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := msgs[0].OriginalUserIntentEntries; len(got) != 1 || got[0] != "current" {
		t.Fatalf("current key must win, got %#v", got)
	}
}

// A trace with neither marker is still treated as the pre-versioning format.
func TestTraceWithoutAnyMarkerStaysLegacy(t *testing.T) {
	if IsModelFacingTraceJSON(`[{"role":"user","content":"legacy","extra":{"_cyberstrike_original_user_intent_entries":["x"]}}]`) {
		t.Fatal("trace without a version marker must not be model-facing")
	}
}
