package ai

import "encoding/json"

// claudeVersion is the Claude API version the request and answer below follow. It refuses temperature.
const claudeVersion = "2026-10-21"

// triageSchema is the object Output accepts for triage. Claude doesn't enforce lengths, so the prompt asks for them.
var triageSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"required":["verdict","reason"],` +
	`"properties":{"verdict":{"type":"string","enum":["true_positive","false_positive","unsure"]},"reason":{"type":"string"}}}`)

// claudeRequest is the body of a Messages API call. Claude wants a schema for JSON, and triage is the only JSON asked for.
func (c Config) claudeRequest(system, user string, maxTokens int, jsonMode bool) map[string]any {
	req := map[string]any{"model": c.Model, "max_tokens": maxTokens, "system": system,
		"messages": []map[string]string{{"role": "user", "content": user}}}
	if jsonMode {
		req["output_config"] = map[string]any{"format": map[string]any{"type": "json_schema", "schema": triageSchema}}
	}
	return req
}

// claudeAnswer reads a Messages API answer: its text blocks, without the model's thinking. spent is what the call
// counts as when the answer can't be read or has no usage.
func claudeAnswer(b []byte, spent Answer) (Answer, error) {
	var out struct {
		Type       string
		Content    []struct{ Type, Text string }
		StopReason string `json:"stop_reason"`
		Usage      struct {
			Input      int64 `json:"input_tokens"` // without the cached ones
			CacheWrite int64 `json:"cache_creation_input_tokens"`
			CacheRead  int64 `json:"cache_read_input_tokens"`
			Output     int64 `json:"output_tokens"`
		}
	}
	if err := json.Unmarshal(b, &out); err != nil || out.Type != "message" {
		return spent, &CallError{ErrEndpoint, "not a Messages API answer"}
	}
	a := Answer{PromptTokens: out.Usage.Input + out.Usage.CacheWrite + out.Usage.CacheRead, Completion: out.Usage.Output}
	if a.PromptTokens+a.Completion == 0 {
		a = spent
	}
	if out.StopReason == "refusal" { // text before it is a cut-off answer, never one to show
		return a, &CallError{ErrRefused, "stop_reason refusal"}
	}
	for _, block := range out.Content {
		if block.Type == "text" {
			a.Content += block.Text
		}
	}
	return a, nil
}
