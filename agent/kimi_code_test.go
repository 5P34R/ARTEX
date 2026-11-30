package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestKimiCodeConfig(t *testing.T) {
	cfg := ConfigFrom("kimi-code", "", "https://ignored.example", "ignored-key", "")
	if cfg.Format != FormatKimiCode || cfg.BaseURL != KimiCodeBaseURL || cfg.APIKey != "" || cfg.Model != "kimi-for-coding" || cfg.NeedsAPIKey() || cfg.Provider() != "kimi-code" {
		t.Fatalf("config: %+v", cfg)
	}
	if _, err := cfg.NewProvider(); err == nil {
		t.Fatal("a Kimi Code provider without a token source must not build")
	}
}

func TestKimiCodeStreamUsesOAuthAndDeviceHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/messages" {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer kimi-access" {
			t.Errorf("authorization = %q", got)
		}
		if got := r.Header.Get("X-Api-Key"); got != "" {
			t.Errorf("x-api-key leaked: %q", got)
		}
		for key, want := range map[string]string{
			"X-Msh-Platform": "kimi_cli", "X-Msh-Version": kimiCLIVersion, "X-Msh-Device-Id": "device-123",
		} {
			if got := r.Header.Get(key); got != want {
				t.Errorf("%s = %q, want %q", key, got, want)
			}
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, strings.Join([]string{
			`event: message_start`, `data: {"type":"message_start","message":{"id":"msg_1","usage":{"input_tokens":2,"output_tokens":0}}}`, ``,
			`event: content_block_delta`, `data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hello from Kimi"}}`, ``,
			`event: message_delta`, `data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":3}}`, ``,
			`event: message_stop`, `data: {"type":"message_stop"}`, ``,
		}, "\n"))
	}))
	defer srv.Close()
	old := kimiCodeEndpoint
	kimiCodeEndpoint = srv.URL
	defer func() { kimiCodeEndpoint = old }()

	cfg := ConfigFrom("kimi-code", "kimi-test", "", "", "")
	tokens := TokenSourceFunc(func(context.Context) (string, error) { return "kimi-access", nil })
	cfg.TokenSource = &tokens
	cfg.KimiDeviceID = "device-123"
	provider, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	var text strings.Builder
	for ev, err := range provider.Stream(context.Background(), llm.CompletionRequest{
		Messages: []llm.Message{{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "hi"}}}}, MaxTokens: 64,
	}) {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Type == llm.SETextDelta {
			text.WriteString(ev.Text)
		}
	}
	if text.String() != "hello from Kimi" {
		t.Fatalf("text = %q", text.String())
	}
}

func TestAdaptKimiThinking(t *testing.T) {
	raw, err := adaptKimiThinking([]byte(`{"model":"k3.1-pro","thinking":{"type":"disabled"},"messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	if got := body["thinking"].(map[string]any)["type"]; got != "enabled" {
		t.Fatalf("thinking.type = %v, want enabled", got)
	}
	other := []byte(`{"model":"claude-test","thinking":{"type":"disabled"}}`)
	got, err := adaptKimiThinking(other)
	if err != nil || string(got) != string(other) {
		t.Fatalf("non-Kimi body changed: %s %v", got, err)
	}
}

func TestRepairKimiToolResults(t *testing.T) {
	raw, err := repairKimiToolResults([]byte(`{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"search_all_worker_traces:2","name":"search_all_worker_traces","input":{}},{"type":"tool_use","id":"search_all_worker_traces:3","name":"search_all_worker_traces","input":{}}]},{"role":"user","content":"continue"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		Messages []struct {
			Role    string `json:"role"`
			Content []struct {
				Type    string `json:"type"`
				ID      string `json:"tool_use_id"`
				Text    string `json:"text"`
				Content string `json:"content"`
				IsError bool   `json:"is_error"`
			} `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Messages) != 2 || len(body.Messages[1].Content) != 3 {
		t.Fatalf("repaired messages = %+v", body.Messages)
	}
	for i, id := range []string{"search_all_worker_traces:2", "search_all_worker_traces:3"} {
		got := body.Messages[1].Content[i]
		if got.Type != "tool_result" || got.ID != id || !got.IsError || got.Content != kimiInterruptedToolResult {
			t.Errorf("result %d = %+v", i, got)
		}
	}
	if got := body.Messages[1].Content[2]; got.Type != "text" || got.Text != "continue" {
		t.Fatalf("original user text = %+v", got)
	}
}

func TestRepairKimiToolResultsLeavesValidHistoryUnchanged(t *testing.T) {
	raw := []byte(`{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"a","name":"Read","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"a","content":"ok"}]}]}`)
	got, err := repairKimiToolResults(raw)
	if err != nil || string(got) != string(raw) {
		t.Fatalf("valid history changed: %s %v", got, err)
	}
}

func TestKimiCodeTokenFailureDoesNotFailOver(t *testing.T) {
	transport := &kimiCodeTransport{base: http.DefaultTransport}
	if _, err := transport.RoundTrip(httptest.NewRequest(http.MethodGet, "http://example.invalid", nil)); err == nil || !strings.Contains(err.Error(), "no-failover") {
		t.Fatalf("missing token source error = %v", err)
	}
}
