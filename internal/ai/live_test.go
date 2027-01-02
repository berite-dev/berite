package ai

import (
	"cmp"
	"context"
	"errors"
	"os"
	"testing"
)

// TestLive asks the model in BERITE_AI_* what Berite asks it, through the same prompts and checks. Only with
// BERITE_AI_LIVE=1: it spends the endpoint's tokens. Repeat an action with -run TestLive/triage -count=10.
func TestLive(t *testing.T) {
	if os.Getenv("BERITE_AI_LIVE") != "1" {
		t.Skip("BERITE_AI_LIVE not set: asks a real model")
	}
	c, err := ParseConfig(func(k string) string {
		if k == "BERITE_AI_PROXY" { // no ai-proxy outside compose
			return cmp.Or(os.Getenv(k), "off")
		}
		return os.Getenv(k)
	})
	if err != nil || !c.Enabled() {
		t.Fatalf("set BERITE_AI_BASE_URL and BERITE_AI_MODEL: %v", err)
	}
	f := Finding{Kind: "sast", Title: "subprocess call with shell=True", Severity: "high", Sources: []string{"bandit B602"},
		CWE: []string{"CWE-78"}, File: "app/run.py", Line: 7, Description: "subprocess call with shell=True identified, security issue.",
		Code: "  6     name = request.args.get('name')\n> 7     subprocess.call('echo ' + name, shell=True)"}
	for _, action := range Actions {
		t.Run(action, func(t *testing.T) {
			system, user := Prompt(action, f)
			a, err := c.Chat(context.Background(), system, user, MaxTokens, action == "triage")
			if err != nil {
				t.Fatal(err)
			}
			out, err := Output(action, a.Content)
			if err != nil {
				t.Fatalf("%v: %q", err, a.Content)
			}
			if a.Estimated {
				t.Error("no token usage in the answer: the monthly cap would count an estimate")
			}
			t.Logf("%d + %d tokens: %s", a.PromptTokens, a.Completion, out)
		})
	}
	t.Run("wrong key", func(t *testing.T) {
		if c.apiKey == "" {
			t.Skip("the endpoint has no key")
		}
		c := c
		c.apiKey = "wrong"
		_, err := c.Chat(context.Background(), "", "Say hi.", 16, false)
		if ce := (*CallError)(nil); !errors.As(err, &ce) || ce.Class != ErrEndpoint {
			t.Errorf("%v, want class %s", err, ErrEndpoint)
		}
	})
}
