package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"

	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/llm"
)

const FormatKimiCode llm.Format = "kimi-code"

const (
	KimiCodeBaseURL = "https://api.kimi.com/coding"
	kimiCLIVersion  = "2.8.0"
)

var kimiCodeEndpoint = KimiCodeBaseURL

const kimiCodePlaceholderKey = "kimi-code-oauth"

func sanitizeKimiHeader(s, fallback string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return -1
		}
		return r
	}, s)
	if s = strings.TrimSpace(s); s != "" {
		return s
	}
	return fallback
}

// KimiCommonHeaders matches the device fingerprint used by Kimi Code's public
// device authorization and coding endpoints. DeviceID is stable per ARTEX install.
func KimiCommonHeaders(deviceID string) http.Header {
	host, _ := os.Hostname()
	h := make(http.Header)
	h.Set("User-Agent", "KimiCLI/"+kimiCLIVersion)
	h.Set("X-Msh-Platform", "kimi_cli")
	h.Set("X-Msh-Version", kimiCLIVersion)
	h.Set("X-Msh-Device-Name", sanitizeKimiHeader(host, "unknown"))
	h.Set("X-Msh-Device-Model", sanitizeKimiHeader(runtime.GOOS+" "+runtime.GOARCH, "unknown"))
	h.Set("X-Msh-Os-Version", sanitizeKimiHeader(runtime.Version(), "unknown"))
	h.Set("X-Msh-Device-Id", sanitizeKimiHeader(deviceID, "unknown"))
	return h
}

type kimiCodeTransport struct {
	base     http.RoundTripper
	tokens   TokenSource
	deviceID string
}

func (t *kimiCodeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.tokens == nil {
		return nil, fmt.Errorf("%s Kimi Code profile has no signed-in account", llmpool.NoFailoverMarker)
	}
	token, err := t.tokens.AccessToken(req.Context())
	if err != nil {
		return nil, fmt.Errorf("%s Kimi Code sign-in: %w", llmpool.NoFailoverMarker, err)
	}
	out := req.Clone(req.Context())
	out.Header = req.Header.Clone()
	for k, values := range KimiCommonHeaders(t.deviceID) {
		out.Header[k] = append([]string(nil), values...)
	}
	out.Header.Set("Authorization", "Bearer "+token)
	out.Header.Del("X-Api-Key")
	if req.Method == http.MethodPost && req.Body != nil && strings.HasSuffix(req.URL.Path, "/v1/messages") {
		raw, err := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
		body, err := adaptKimiThinking(raw)
		if err != nil {
			return nil, err
		}
		body, err = repairKimiToolResults(body)
		if err != nil {
			return nil, err
		}
		out.Body = io.NopCloser(bytes.NewReader(body))
		out.ContentLength = int64(len(body))
		out.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	}
	resp, err := t.base.RoundTrip(out)
	if err != nil || resp == nil || resp.StatusCode < 400 {
		return resp, err
	}
	if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusTooManyRequests {
		return resp, nil
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	_ = resp.Body.Close()
	message := "Kimi Code request was refused; check the sign-in and subscription usage"
	if len(bytes.TrimSpace(raw)) > 0 {
		message += ": " + truncateRunes(string(raw), 300)
	}
	body, _ := jsonMarshalError(llmpool.NoFailoverMarker + " " + message)
	return syntheticJSONResponse(resp, resp.StatusCode, body), nil
}

func adaptKimiThinking(raw []byte) ([]byte, error) {
	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, fmt.Errorf("Kimi Code request body is not a JSON object: %w", err)
	}
	var modelName string
	if err := json.Unmarshal(body["model"], &modelName); err != nil || !strings.EqualFold(modelName, "k3.1-pro") {
		return raw, nil
	}
	thinking := map[string]any{}
	if len(body["thinking"]) == 0 || json.Unmarshal(body["thinking"], &thinking) != nil {
		return raw, nil
	}
	if kind, _ := thinking["type"].(string); !strings.EqualFold(kind, "disabled") {
		return raw, nil
	}
	thinking["type"] = "enabled"
	encoded, _ := json.Marshal(thinking)
	body["thinking"] = encoded
	return json.Marshal(body)
}

const kimiInterruptedToolResult = "Tool execution was interrupted before a result was recorded. Do not assume it succeeded; rerun the tool if its result is still needed."

func repairKimiToolResults(raw []byte) ([]byte, error) {
	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, fmt.Errorf("Kimi Code request body is not a JSON object: %w", err)
	}
	if len(body["messages"]) == 0 {
		return raw, nil
	}
	var messages []json.RawMessage
	if err := json.Unmarshal(body["messages"], &messages); err != nil {
		return nil, fmt.Errorf("Kimi Code request messages are not an array: %w", err)
	}
	out := make([]json.RawMessage, 0, len(messages))
	changed := false
	for i, rawMessage := range messages {
		out = append(out, rawMessage)
		message, err := decodeKimiMessage(rawMessage)
		if err != nil {
			return nil, err
		}
		var role string
		if err := json.Unmarshal(message["role"], &role); err != nil || role != "assistant" {
			continue
		}
		calls := kimiToolUseIDs(message["content"])
		if len(calls) == 0 {
			continue
		}
		answered := map[string]bool{}
		var next map[string]json.RawMessage
		if i+1 < len(messages) {
			next, err = decodeKimiMessage(messages[i+1])
			if err != nil {
				return nil, err
			}
			var nextRole string
			if err := json.Unmarshal(next["role"], &nextRole); err == nil && nextRole == "user" {
				for _, id := range kimiToolResultIDs(next["content"]) {
					answered[id] = true
				}
			} else {
				next = nil
			}
		}
		var missing []json.RawMessage
		seen := map[string]bool{}
		for _, id := range calls {
			if answered[id] || seen[id] {
				continue
			}
			seen[id] = true
			result, _ := json.Marshal(map[string]any{
				"type": "tool_result", "tool_use_id": id,
				"content": kimiInterruptedToolResult, "is_error": true,
			})
			missing = append(missing, result)
		}
		if len(missing) == 0 {
			continue
		}
		changed = true
		if next == nil {
			newMessage, _ := json.Marshal(map[string]any{"role": "user", "content": missing})
			out = append(out, newMessage)
			continue
		}
		content, err := prependKimiToolResults(next["content"], missing)
		if err != nil {
			return nil, err
		}
		next["content"] = content
		messages[i+1], err = json.Marshal(next)
		if err != nil {
			return nil, err
		}
	}
	if !changed {
		return raw, nil
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	body["messages"] = encoded
	return json.Marshal(body)
}

func decodeKimiMessage(raw json.RawMessage) (map[string]json.RawMessage, error) {
	var message map[string]json.RawMessage
	if err := json.Unmarshal(raw, &message); err != nil {
		return nil, fmt.Errorf("Kimi Code request message is not an object: %w", err)
	}
	return message, nil
}

func kimiToolUseIDs(raw json.RawMessage) []string {
	var blocks []map[string]json.RawMessage
	if json.Unmarshal(raw, &blocks) != nil {
		return nil
	}
	var ids []string
	for _, block := range blocks {
		var kind, id string
		if json.Unmarshal(block["type"], &kind) == nil && kind == "tool_use" &&
			json.Unmarshal(block["id"], &id) == nil && id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

func kimiToolResultIDs(raw json.RawMessage) []string {
	var blocks []map[string]json.RawMessage
	if json.Unmarshal(raw, &blocks) != nil {
		return nil
	}
	var ids []string
	for _, block := range blocks {
		var kind, id string
		if json.Unmarshal(block["type"], &kind) == nil && kind == "tool_result" &&
			json.Unmarshal(block["tool_use_id"], &id) == nil && id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

func prependKimiToolResults(raw json.RawMessage, results []json.RawMessage) (json.RawMessage, error) {
	var existing []json.RawMessage
	if len(raw) > 0 && string(raw) != "null" && json.Unmarshal(raw, &existing) != nil {
		var text string
		if err := json.Unmarshal(raw, &text); err != nil {
			return nil, fmt.Errorf("Kimi Code tool-result message has unsupported content")
		}
		block, _ := json.Marshal(map[string]string{"type": "text", "text": text})
		existing = []json.RawMessage{block}
	}
	return json.Marshal(append(results, existing...))
}

func jsonMarshalError(message string) ([]byte, error) {
	return json.Marshal(map[string]any{"error": map[string]string{"message": message}})
}
