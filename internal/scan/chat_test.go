package scan

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/auth"
)

// mmKey is a Mattermost-like signing key: the private key and AsymmetricSigningPublicKey (base64 DER).
func mmKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return k, base64.StdEncoding.EncodeToString(der)
}

// mmTriggerID signs a trigger_id the way Mattermost does: base64("<client>:<user>:<ms>:<channel>:" + base64(sig)).
func mmTriggerID(t *testing.T, k *ecdsa.PrivateKey, client, user, channel string, at time.Time) string {
	t.Helper()
	data := client + ":" + user + ":" + strconv.FormatInt(at.UnixMilli(), 10) + ":" + channel + ":"
	sum := sha256.Sum256([]byte(data))
	sig, err := ecdsa.SignASN1(rand.Reader, k, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString([]byte(data + base64.StdEncoding.EncodeToString(sig)))
}

// mmIDs are fake 26-character Mattermost ids, made at run time.
func mmIDs(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = (randHex(13) + strings.Repeat("a", 26))[:26]
	}
	return out
}

// TestChatSettings: every startup refusal of §4, with its exact text, and good values for both servers.
func TestChatSettings(t *testing.T) {
	_, pub := mmKey(t)
	rsa := "MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAL" // not an ECDSA key
	ids := mmIDs(3)
	mmTok, zuTok := ids[0], "Ab"+randHex(15)
	mm := []string{"BERITE_CHAT", "mattermost", "BERITE_CHAT_URL", "https://chat.example.org"}
	zu := []string{"BERITE_CHAT", "zulip", "BERITE_CHAT_URL", "https://zulip.example.org:8443"}
	for _, c := range []struct {
		env  []string
		want string
	}{
		{[]string{"BERITE_CHAT_URL", "https://chat.example.org"}, "BERITE_CHAT_URL needs BERITE_CHAT: set it to mattermost, zulip or matrix, or leave every BERITE_CHAT_* setting empty"},
		{[]string{"BERITE_CHAT_USERS", "1"}, "BERITE_CHAT_USERS needs BERITE_CHAT: set it to mattermost, zulip or matrix, or leave every BERITE_CHAT_* setting empty"},
		{[]string{"BERITE_CHAT", "slack", "BERITE_CHAT_URL", "https://chat.example.org"}, "BERITE_CHAT: want mattermost, zulip or matrix, or empty for no chat"},
		{[]string{"BERITE_CHAT", "zulip"}, "BERITE_CHAT_URL is required with BERITE_CHAT: the chat server's https://<host>[:port]"},
		{[]string{"BERITE_CHAT", "zulip", "BERITE_CHAT_URL", "http://zulip.example.org"}, "BERITE_CHAT_URL: want https://<host>[:port] (no path, no credentials)"},
		{[]string{"BERITE_CHAT", "zulip", "BERITE_CHAT_URL", "https://zulip.example.org/chat"}, "BERITE_CHAT_URL: want https://<host>[:port] (no path, no credentials)"},
		{append(mm, "BERITE_CHAT_ALERT_BOT", "b@x.org"), "BERITE_CHAT_ALERT_BOT is for Zulip: a Mattermost incoming webhook posts only to its own channel; leave it empty"},
		{append(mm, "BERITE_CHAT_ALERT_CHANNEL", "ops"), "BERITE_CHAT_ALERT_CHANNEL is for Zulip: a Mattermost incoming webhook posts only to its own channel; leave it empty"},
		{append(zu, "BERITE_CHAT_SIGNING_KEY", pub), "BERITE_CHAT_SIGNING_KEY is for Mattermost: Zulip signs nothing; leave it empty"},
		{append(mm, "BERITE_CHAT_ALERT_TOKEN", strings.ToUpper(mmTok)), "BERITE_CHAT_ALERT_TOKEN: want the incoming webhook's key, the 26 lower-case letters and digits at the end of its URL"},
		{append(zu, "BERITE_CHAT_ALERT_TOKEN", mmTok), "BERITE_CHAT_ALERT_TOKEN: want the incoming-webhook bot's API key, 32 letters and digits"},
		{append(zu, "BERITE_CHAT_ALERT_TOKEN", zuTok), "BERITE_CHAT_ALERT_BOT is required with BERITE_CHAT_ALERT_TOKEN on Zulip: the incoming-webhook bot's email"},
		{append(zu, "BERITE_CHAT_ALERT_TOKEN", zuTok, "BERITE_CHAT_ALERT_BOT", "bot:x@chat.example.org"), "BERITE_CHAT_ALERT_BOT: want the bot's email, e.g. berite-alerts-bot@chat.example.org"},
		{append(zu, "BERITE_CHAT_ALERT_TOKEN", zuTok, "BERITE_CHAT_ALERT_BOT", "bot@chat.example.org"), "BERITE_CHAT_ALERT_CHANNEL is required with BERITE_CHAT_ALERT_TOKEN on Zulip: the stream's name"},
		{append(zu, "BERITE_CHAT_ALERT_CHANNEL", strings.Repeat("s", 61)), "BERITE_CHAT_ALERT_CHANNEL: want a stream name of at most 60 characters"},
		{append(zu, "BERITE_CHAT_ALERT_CHANNEL", "ops\u202e"), "BERITE_CHAT_ALERT_CHANNEL: want a stream name of at most 60 characters"},
		{append(mm, "BERITE_CHAT_COMMAND_TOKEN", mmTok+"a"), "BERITE_CHAT_COMMAND_TOKEN: want the slash command's token, 26 lower-case letters and digits"},
		{append(zu, "BERITE_CHAT_COMMAND_TOKEN", "x"), "BERITE_CHAT_COMMAND_TOKEN: want the outgoing-webhook bot's token, 32 letters and digits"},
		{append(zu, "BERITE_CHAT_COMMAND_TOKEN", zuTok), "BERITE_CHAT_CHANNELS is required with BERITE_CHAT_COMMAND_TOKEN: the ids of the channels commands may come from"},
		{append(mm, "BERITE_CHAT_COMMAND_TOKEN", mmTok, "BERITE_CHAT_CHANNELS", ids[1]), "BERITE_CHAT_SIGNING_KEY is required with BERITE_CHAT_COMMAND_TOKEN on Mattermost: AsymmetricSigningPublicKey from https://chat.example.org/api/v4/config/client?format=old"},
		{append(mm, "BERITE_CHAT_SIGNING_KEY", rsa), "BERITE_CHAT_SIGNING_KEY: want Mattermost's AsymmetricSigningPublicKey (base64 of an ECDSA P-256 public key)"},
		{append(mm, "BERITE_CHAT_SIGNING_KEY", "not base64!"), "BERITE_CHAT_SIGNING_KEY: want Mattermost's AsymmetricSigningPublicKey (base64 of an ECDSA P-256 public key)"},
		{append(mm, "BERITE_CHAT_CHANNELS", ids[1]+",town-square"), "BERITE_CHAT_CHANNELS: want a comma list of Mattermost channel ids (26 lower-case letters and digits)"},
		{append(mm, "BERITE_CHAT_USERS", "alice"), "BERITE_CHAT_USERS: want a comma list of Mattermost user ids (26 lower-case letters and digits)"},
		{append(zu, "BERITE_CHAT_CHANNELS", "7,ops"), "BERITE_CHAT_CHANNELS: want a comma list of Zulip stream ids (numbers)"},
		{append(zu, "BERITE_CHAT_USERS", "0"), "BERITE_CHAT_USERS: want a comma list of Zulip user ids (numbers)"},
	} {
		if _, err := NewChat(envOf(c.env...)); err == nil || err.Error() != c.want {
			t.Errorf("%v: %v, want %q", c.env, err, c.want)
		}
	}
	if c, err := NewChat(envOf()); err != nil || c.Server != "" {
		t.Errorf("off: %+v %v", c, err)
	}
	c, err := NewChat(envOf(append(mm, "BERITE_CHAT_ALERT_TOKEN", mmTok, "BERITE_CHAT_COMMAND_TOKEN", ids[2], "BERITE_CHAT_SIGNING_KEY", pub,
		"BERITE_CHAT_CHANNELS", ids[1]+", "+ids[2], "BERITE_CHAT_USERS", ids[0])...))
	if err != nil || c.URL != "https://chat.example.org" || c.Host != "chat.example.org" || c.SigningKey == nil || len(c.Channels) != 2 || c.Channels[1] != ids[2] ||
		len(c.Users) != 1 || c.AlertToken != mmTok {
		t.Errorf("mattermost: %+v %v", c, err)
	}
	c, err = NewChat(envOf(append(zu, "BERITE_CHAT_ALERT_TOKEN", zuTok, "BERITE_CHAT_ALERT_BOT", "berite-alerts-bot@zulip.example.org",
		"BERITE_CHAT_ALERT_CHANNEL", "security alerts", "BERITE_CHAT_COMMAND_TOKEN", zuTok, "BERITE_CHAT_CHANNELS", "7", "BERITE_CHAT_USERS", "9,12")...))
	if err != nil || c.Host != "zulip.example.org:8443" || c.AlertChannel != "security alerts" || len(c.Users) != 2 {
		t.Errorf("zulip: %+v %v", c, err)
	}
	if err := ChatCA(envOf("BERITE_CHAT_CA_FILE", "/etc/hostname"), &c); err == nil || err.Error() != "BERITE_CHAT_CA_FILE: want the absolute path of a PEM CA file the worker can read" {
		t.Errorf("CA: %v", err)
	}
}

// TestChatPage: the Integrations page lists for each chat server exactly the settings NewChat takes for it. From these
// lists it tells which lines of the old server to empty first: one that is missing stops Berite after the change. And
// alerts work without the settings it says may stay empty.
func TestChatPage(t *testing.T) {
	_, pub := mmKey(t)
	ids, zu := mmIDs(4), "Ab"+randHex(15)
	page, err := os.ReadFile("../../web/app/src/integrations.js")
	if err != nil {
		t.Fatal(err)
	}
	names := func(re, in string) []string {
		t.Helper()
		m := regexp.MustCompile(re).FindStringSubmatch(in)
		if m == nil {
			t.Fatalf("not on the page: %s", re)
		}
		return regexp.MustCompile(`BERITE_CHAT_\w+`).FindAllString(m[1], -1)
	}
	optional := names(`(?s)OPTIONAL = \[(.*?)\]`, string(page))
	all := map[string]bool{"BERITE_CHAT_CA_FILE": true} // any server's; an old one stops nothing
	for server, env := range map[string][]string{
		"mattermost": {"BERITE_CHAT_URL", "https://mm.example.org", "BERITE_CHAT_ALERT_TOKEN", ids[0], "BERITE_CHAT_COMMAND_TOKEN", ids[1],
			"BERITE_CHAT_SIGNING_KEY", pub, "BERITE_CHAT_CHANNELS", ids[2], "BERITE_CHAT_USERS", ids[3]},
		"zulip": {"BERITE_CHAT_URL", "https://zulip.example.org", "BERITE_CHAT_ALERT_TOKEN", zu, "BERITE_CHAT_ALERT_BOT", "b@zulip.example.org",
			"BERITE_CHAT_ALERT_CHANNEL", "ops", "BERITE_CHAT_COMMAND_TOKEN", zu, "BERITE_CHAT_CHANNELS", "7", "BERITE_CHAT_USERS", "9"},
		"matrix": {"BERITE_CHAT_URL", "https://matrix.example.org", "BERITE_CHAT_ALERT_TOKEN", mxFakeToken(), "BERITE_CHAT_ALERT_CHANNEL", "!a:example.org",
			"BERITE_CHAT_CHANNELS", "!b:example.org", "BERITE_CHAT_USERS", "@c:example.org"},
	} {
		if _, err := NewChat(envOf(append(env, "BERITE_CHAT", server)...)); err != nil {
			t.Errorf("%s with every setting it takes: %v", server, err)
		}
		listed, want, must := names(`(?s)id: '`+server+`'.*?env: \[(.*?)\]`, string(page)), []string{}, []string{"BERITE_CHAT", server}
		for i := 0; i < len(env); i += 2 {
			want = append(want, env[i])
			all[env[i]] = true
			if !slices.Contains(optional, env[i]) {
				must = append(must, env[i], env[i+1])
			}
		}
		if c, err := NewChat(envOf(must...)); err != nil || !c.alertsOn() {
			t.Errorf("%s without what may stay empty: alerts on: %t, %v", server, c.alertsOn(), err)
		}
		slices.Sort(listed)
		slices.Sort(want)
		if !slices.Equal(listed, want) {
			t.Errorf("%s: the page lists %v, NewChat takes %v", server, listed, want)
		}
	}
	for _, k := range chatSettings {
		if !all[k] {
			t.Errorf("%s: no server above takes it: add it there and to the page", k)
		}
	}
}

// TestMMTrigger: only Mattermost's signature over this user, this channel and a time within a minute passes.
func TestMMTrigger(t *testing.T) {
	k, _ := mmKey(t)
	other, _ := mmKey(t)
	ids := mmIDs(4)
	client, user, channel := ids[0], ids[1], ids[2]
	now := time.Now()
	good := mmTriggerID(t, k, client, user, channel, now.Add(-50*time.Second))
	if got, ok := mmTrigger(&k.PublicKey, good, user, channel, now); !ok || got != client {
		t.Fatalf("valid: %q %v", got, ok)
	}
	raw, _ := base64.StdEncoding.DecodeString(good)
	swapped := base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), user, ids[3], 1)))
	for name, c := range map[string]struct{ trigger, user, channel string }{
		"other user":          {good, ids[3], channel},
		"other channel":       {good, user, ids[3]},
		"user swapped inside": {swapped, ids[3], channel},
		"61 s old":            {mmTriggerID(t, k, client, user, channel, now.Add(-61*time.Second)), user, channel},
		"61 s ahead":          {mmTriggerID(t, k, client, user, channel, now.Add(61*time.Second)), user, channel},
		"wrong key":           {mmTriggerID(t, other, client, user, channel, now), user, channel},
		"bad base64":          {"%%%", user, channel},
		"empty":               {"", user, channel},
		"no signature":        {base64.StdEncoding.EncodeToString([]byte(client + ":" + user + ":1:" + channel + ":")), user, channel},
		"empty user, channel": {mmTriggerID(t, k, client, "", "", now), "", ""},
		"five fields":         {mmTriggerID(t, k, client+":x", user, channel, now), user, channel},
	} {
		if _, ok := mmTrigger(&k.PublicKey, c.trigger, c.user, c.channel, now); ok {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, ok := mmTrigger(nil, good, user, channel, now); ok {
		t.Error("no key: accepted")
	}
}

// TestChatLimiter: 10 commands a minute per user, 1 scan a minute, each user on their own.
func TestChatLimiter(t *testing.T) {
	l := &chatLimiter{users: map[string]*chatUse{}}
	now := time.Now()
	if l.allow("u", true, now) != "" || l.allow("u", true, now.Add(30*time.Second)) != "One scan a minute: try again in 31 s." {
		t.Error("second scan within a minute")
	}
	for i := range 9 {
		if no := l.allow("u", false, now.Add(time.Duration(i)*time.Second)); no != "" {
			t.Fatalf("command %d: %s", i+2, no)
		}
	}
	if no := l.allow("u", false, now.Add(10*time.Second)); no != "Slow down: at most 10 commands a minute." {
		t.Errorf("11th command: %q", no)
	}
	if l.allow("v", true, now.Add(10*time.Second)) != "" {
		t.Error("another user limited")
	}
	if l.allow("u", true, now.Add(61*time.Second)) != "" {
		t.Error("after a minute")
	}
}

// TestChatLimiterFlood: forged Zulip senders (a leaked token) inside one minute hit the provider's cap and cost
// milliseconds, not a walk of the whole map on every call.
func TestChatLimiterFlood(t *testing.T) {
	l := &chatLimiter{users: map[string]*chatUse{}}
	now := time.Now()
	for _, n := range []int{10000, 20000, 40000} {
		start, ok := time.Now(), 0
		for i := range n {
			if l.allow("zulip:"+strconv.Itoa(i), false, now) == "" {
				ok++
			}
		}
		if d := time.Since(start); d > time.Second || ok != 60 || len(l.users) > 61 {
			t.Errorf("%d distinct senders in one minute: %v, %d answered, map %d", n, d, ok, len(l.users))
		}
		if no := l.allow("mattermost:u", false, now); no != "" {
			t.Errorf("mattermost under zulip's cap: %q", no)
		}
		l.users = map[string]*chatUse{}
	}
}

func TestZulipText(t *testing.T) {
	for in, want := range map[string]string{"@**Berite** status 12": " status 12", "@_**Berite bot|12** scan team/app": " scan team/app",
		"  help": "help", "status 3": "status 3", "@**unclosed status": "@**unclosed status"} {
		if got := zulipText(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// TestChatHooksOff: both routes answer 404 while off or on for the other server, 401 for a wrong token (Mattermost:
// before the body is read) and 401 bad trigger, all before any database call (no pool here).
func TestChatHooksOff(t *testing.T) {
	k, _ := mmKey(t)
	ids := mmIDs(3)
	tok, ztok := ids[0], "Zz"+randHex(15)
	mm := &Service{Chat: Chat{Server: "mattermost", CommandToken: tok, SigningKey: &k.PublicKey, Channels: ids[1:2]}}
	zu := &Service{Chat: Chat{Server: "zulip", CommandToken: ztok, Channels: []string{"7"}}}
	form := "user_id=" + ids[2] + "&channel_id=" + ids[1] + "&text=status+1&trigger_id="
	for _, c := range []struct {
		name string
		h    http.HandlerFunc
		body string
		hdr  map[string]string
		code int
		want string
	}{
		{"mattermost off", (&Service{}).MattermostHook, "", nil, 404, `{"error":"not found"}`},
		{"zulip on mattermost", mm.ZulipHook, "", nil, 404, `{"error":"not found"}`},
		{"mattermost on zulip", zu.MattermostHook, "", nil, 404, `{"error":"not found"}`},
		{"no token", mm.MattermostHook, form, nil, 401, `{"error":"bad token"}`},
		{"form token only", mm.MattermostHook, form + "&token=" + tok, nil, 401, `{"error":"bad token"}`},
		{"wrong token", mm.MattermostHook, form, map[string]string{"Authorization": "Token " + ids[1]}, 401, `{"error":"bad token"}`},
		{"no trigger", mm.MattermostHook, form, map[string]string{"Authorization": "Token " + tok}, 401, `{"error":"bad trigger"}`},
		{"forged user", mm.MattermostHook, form + mmTriggerID(t, k, "c", ids[1], ids[1], time.Now()), map[string]string{"Authorization": "Token " + tok}, 401, `{"error":"bad trigger"}`},
		{"zulip wrong token", zu.ZulipHook, `{"token":"` + strings.ToUpper(ztok) + `","data":"status 1","message":{"id":1,"sender_id":9,"type":"stream","stream_id":7}}`, nil, 401, `{"error":"bad token"}`},
		{"zulip not JSON", zu.ZulipHook, `token=` + ztok, nil, 400, `{"error":"invalid JSON body"}`},
		{"zulip no sender", zu.ZulipHook, `{"token":"` + ztok + `","data":"help","message":{"id":1,"type":"stream","stream_id":7}}`, nil, 400, `{"error":"message without an id or a sender_id"}`},
		{"zulip help, unlisted stream", zu.ZulipHook, `{"token":"` + ztok + `","data":"help","message":{"id":1,"sender_id":9,"type":"stream","stream_id":8}}`, nil, 200,
			`{"content":"Berite takes no commands in this channel: its id isn't in BERITE_CHAT_CHANNELS."}`},
		{"zulip DM, unlisted user", zu.ZulipHook, `{"token":"` + ztok + `","data":"help","message":{"id":1,"sender_id":9,"type":"private"}}`, nil, 200,
			`{"content":"Berite answers direct messages only from the users in BERITE_CHAT_USERS."}`},
		{"zulip help", zu.ZulipHook, `{"token":"` + ztok + `","data":"@**Berite** help","message":{"id":1,"sender_id":9,"type":"stream","stream_id":7}}`, nil, 200,
			`{"content":"Berite commands (mention me with one of these):`},
	} {
		code, b := req(c.h, "POST", "/v1/hooks/x", c.body, c.hdr)
		if code != c.code || !strings.HasPrefix(string(b), c.want) {
			t.Errorf("%s: %d %s, want %d %s", c.name, code, b, c.code, c.want)
		}
	}
	// a command without a role in the list doesn't run: no database call, only the help
	zu.ChatRoles = map[string]auth.Role{"help": auth.Viewer, "scan": auth.Lead}
	for _, cmd := range []string{"status 1", "scan app"} {
		if reply, _ := zu.chatCommand(t.Context(), "zulip", "9", "7", false, "1", nil, cmd); !strings.HasPrefix(reply, "Berite commands") {
			t.Errorf("%s without the role: %s", cmd, reply)
		}
	}
	// the right trigger in an unlisted channel: 200, ephemeral, refused
	body := "user_id=" + ids[2] + "&channel_id=" + ids[2] + "&text=help&trigger_id=" + mmTriggerID(t, k, "c", ids[2], ids[2], time.Now())
	code, b := req(mm.MattermostHook, "POST", "/v1/hooks/mattermost", body, map[string]string{"Authorization": "Token " + tok})
	if want := `{"response_type":"ephemeral","text":"Berite takes no commands in this channel: its id isn't in BERITE_CHAT_CHANNELS."}`; code != 200 || strings.TrimSpace(string(b)) != want {
		t.Errorf("unlisted channel: %d %s", code, b)
	}
}
