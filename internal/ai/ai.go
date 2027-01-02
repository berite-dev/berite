// Package ai is AI assist's model side: its settings, secret masking, prompts and the one call to an OpenAI-compatible
// endpoint or the Claude API. It never reads findings or files itself; internal/scan hands it the text.
package ai

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Config is the AI assist settings (BERITE_AI_BASE_URL and the others ParseConfig reads). BaseURL "" = off.
type Config struct {
	API           string        // BERITE_AI_API: openai (Chat Completions) or anthropic (Claude's Messages API)
	BaseURL       string        // ends without "/": the client adds /chat/completions or /messages
	Model         string        // sent as is and shown in /v1/meta
	MonthlyTokens int64         // prompt + completion tokens per calendar month (UTC)
	Timeout       time.Duration // per call
	PRNotes       bool          // BERITE_AI_PR_NOTES: a triage hint per top new finding in PR/MR comments
	apiKey        string        // unexported: never in a %v of the config, never in JSON
	hc            *http.Client
}

func (c Config) Enabled() bool { return c.BaseURL != "" }

// String keeps the key out of any %v of a Config.
func (c Config) String() string { return "ai.Config{" + c.BaseURL + " " + c.Model + "}" }

// DefaultProxy is the allow-list proxy compose runs for the worker; it lets through only BERITE_AI_BASE_URL's host.
const DefaultProxy = "http://ai-proxy:3128"

// ParseConfig reads the settings through getenv (os.Getenv). A bad value is an error that names the setting and
// never quotes the key. BERITE_AI_PROXY (default DefaultProxy; "off" = connect directly, for a worker outside
// compose) is the proxy of every AI call; the worker's HTTPS_PROXY doesn't apply to them.
func ParseConfig(getenv func(string) string) (Config, error) {
	c := Config{BaseURL: strings.TrimSuffix(getenv("BERITE_AI_BASE_URL"), "/"), Model: getenv("BERITE_AI_MODEL"), apiKey: getenv("BERITE_AI_API_KEY")}
	switch c.API = cmp.Or(getenv("BERITE_AI_API"), "openai"); c.API {
	case "openai", "anthropic":
	default:
		return Config{}, errors.New("BERITE_AI_API: want openai or anthropic (default openai)")
	}
	// its own opt-in: it sends code from every pull request, not one finding a user picked
	switch getenv("BERITE_AI_PR_NOTES") {
	case "", "off":
	case "on":
		c.PRNotes = true
	default:
		return Config{}, errors.New("BERITE_AI_PR_NOTES: want on or off (default off)")
	}
	if c.BaseURL == "" {
		if c.PRNotes {
			return Config{}, errors.New("BERITE_AI_PR_NOTES: on needs AI assist on: set BERITE_AI_BASE_URL and BERITE_AI_MODEL, or set BERITE_AI_PR_NOTES=off")
		}
		return Config{}, nil
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return Config{}, errors.New("BERITE_AI_BASE_URL: want the http(s) base URL of an OpenAI-compatible API or the Claude API, e.g. http://<ollama-host>:11434/v1 (no user info, query or fragment)")
	}
	if c.Model == "" || len(c.Model) > 200 || strings.ContainsFunc(c.Model, unicode.IsControl) {
		return Config{}, errors.New("BERITE_AI_MODEL: want the model name the endpoint serves (required with BERITE_AI_BASE_URL)")
	}
	if strings.ContainsFunc(c.apiKey, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) {
		return Config{}, errors.New("BERITE_AI_API_KEY: must not contain spaces or control characters")
	}
	c.MonthlyTokens = 1_000_000
	if v := getenv("BERITE_AI_MONTHLY_TOKENS"); v != "" {
		if c.MonthlyTokens, err = strconv.ParseInt(v, 10, 64); err != nil || c.MonthlyTokens < 1 {
			return Config{}, errors.New("BERITE_AI_MONTHLY_TOKENS: want an integer >= 1 (default 1000000)")
		}
	}
	c.Timeout = 180 * time.Second
	if v := getenv("BERITE_AI_TIMEOUT"); v != "" {
		if c.Timeout, err = time.ParseDuration(v); err != nil || c.Timeout < time.Second {
			return Config{}, errors.New("BERITE_AI_TIMEOUT: want a Go duration of at least 1s (default 180s)")
		}
	}
	tr := &http.Transport{Proxy: nil, MaxIdleConns: 2, IdleConnTimeout: time.Minute, TLSHandshakeTimeout: 10 * time.Second,
		DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext}
	if p := getenv("BERITE_AI_PROXY"); p != "off" {
		if p == "" {
			p = DefaultProxy
		}
		pu, err := url.Parse(p)
		if err != nil || pu.Scheme != "http" || pu.Host == "" || pu.User != nil || strings.Trim(pu.Path, "/") != "" {
			return Config{}, errors.New("BERITE_AI_PROXY: want http://<host>:<port> (default " + DefaultProxy + "), or off to connect directly")
		}
		tr.Proxy = http.ProxyURL(pu) // plain forwarding for an http:// endpoint, CONNECT for https://
	}
	// No redirects: the proxy allows one host, and a redirect is no answer anyway.
	c.hc = &http.Client{Transport: tr, Timeout: c.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return c, nil
}

// Error classes of a failed call, stored as ai_result.error.
const (
	ErrTimeout     = "timeout"        // no answer within BERITE_AI_TIMEOUT
	ErrUnreachable = "unreachable"    // no connection to the endpoint (or the proxy)
	ErrEndpoint    = "endpoint_error" // the endpoint answered with an error or not as the API in BERITE_AI_API
	ErrRefused     = "refused"        // the model declined to answer (Claude only)
)

// CallError is a failed call. Class is one of the Err* constants; Detail is for the log only (never the prompt, the
// key or the endpoint's body).
type CallError struct{ Class, Detail string }

func (e *CallError) Error() string { return e.Class + ": " + e.Detail }

// Answer is the model's reply and the call's token use.
type Answer struct {
	Content                  string
	PromptTokens, Completion int64
	Estimated                bool // the endpoint reported no usage: characters / 4
}

const maxAnswer = 1 << 20 // bytes of response body read

// Chat asks the model once, at temperature 0 where the API has one. jsonMode asks for the triage JSON object.
func (c Config) Chat(ctx context.Context, system, user string, maxTokens int, jsonMode bool) (Answer, error) {
	path, req := "/chat/completions", map[string]any{"model": c.Model, "temperature": 0, "stream": false, "max_tokens": maxTokens,
		"messages": []map[string]string{{"role": "system", "content": system}, {"role": "user", "content": user}}}
	if jsonMode {
		req["response_format"] = map[string]string{"type": "json_object"}
	}
	if c.API == "anthropic" {
		path, req = "/messages", c.claudeRequest(system, user, maxTokens, jsonMode)
	}
	body, _ := json.Marshal(req)
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return Answer{}, &CallError{ErrEndpoint, "request: " + err.Error()}
	}
	r.Header.Set("Content-Type", "application/json")
	if c.API == "anthropic" {
		r.Header.Set("anthropic-version", claudeVersion)
	}
	if c.apiKey != "" {
		r.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	// a sent request may be billed in full even when no usage comes back: the cap counts this estimate then
	spent := Answer{PromptTokens: int64(len(system)+len(user)) / 4, Completion: int64(maxTokens), Estimated: true}
	resp, err := c.hc.Do(r)
	if err != nil {
		var ne net.Error
		if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout() {
			return spent, &CallError{ErrTimeout, "no answer within the timeout"}
		}
		return Answer{}, &CallError{ErrUnreachable, err.Error()} // *url.Error: method, URL and cause, no header
	}
	defer resp.Body.Close()
	// ai-proxy's own error page (it couldn't connect, or its filter refused): the endpoint never got the request, and
	// the proxy may reset the connection before the page is read
	if resp.Header.Get("Server") == "tinyproxy" {
		return Answer{}, &CallError{ErrUnreachable, "ai-proxy: " + resp.Status}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		var ne net.Error
		if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout() {
			return spent, &CallError{ErrTimeout, "answer not complete within the timeout"}
		}
		return spent, &CallError{ErrUnreachable, "read answer: " + err.Error()}
	}
	if resp.StatusCode != http.StatusOK {
		return spent, &CallError{ErrEndpoint, "status " + resp.Status}
	}
	if len(b) > maxAnswer {
		return spent, &CallError{ErrEndpoint, fmt.Sprintf("answer over %d bytes", maxAnswer)}
	}
	if c.API == "anthropic" {
		return claudeAnswer(b, spent)
	}
	var out struct {
		Choices []struct {
			Message struct{ Content string }
		}
		Usage *struct {
			Prompt     int64 `json:"prompt_tokens"`
			Completion int64 `json:"completion_tokens"`
		}
	}
	if err := json.Unmarshal(b, &out); err != nil || len(out.Choices) == 0 {
		return spent, &CallError{ErrEndpoint, "not a Chat Completions answer"}
	}
	a := Answer{Content: out.Choices[0].Message.Content}
	if out.Usage != nil && out.Usage.Prompt+out.Usage.Completion > 0 {
		a.PromptTokens, a.Completion = out.Usage.Prompt, out.Usage.Completion
	} else {
		a.PromptTokens, a.Completion, a.Estimated = int64(len(system)+len(user))/4, int64(len(a.Content))/4, true
	}
	return a, nil
}
