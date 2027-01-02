package scan

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/auth"
	"github.com/berite-dev/berite/internal/queue"
	"github.com/berite-dev/berite/internal/web"
)

// ChatOps with one self-hosted Mattermost or Zulip (BERITE_CHAT). Alerts: a scan that ends done with new critical or
// high findings queues one chat.alert job in the transaction that marks it done (finish); only the worker has the
// alert token and posts through git-api-proxy. Commands: the chat server POSTs /berite (Mattermost) or a mention of
// the bot (Zulip) to the api, which answers in the HTTP reply, so the api needs no egress.

// ChatAlertJob is one alert, on the worker's integrations queue worker: {"scan_id": N}.
const ChatAlertJob = "chat.alert"

// Chat is BERITE_CHAT and its settings. Both roles: the server and its URL ("" = off). Worker only: the alert token,
// Zulip's bot and stream, the CA. Api only: the command token, Mattermost's signing key and the allow-lists.
type Chat struct {
	Server       string // mattermost | zulip
	URL, Host    string // https://<host>[:port], <host>[:port]
	AlertToken   string
	AlertBot     string       // Zulip: the incoming-webhook bot's email
	AlertChannel string       // Zulip: the stream
	client       *http.Client // trusts the system roots plus BERITE_CHAT_CA_FILE; nil = gitHTTP
	CommandToken string
	SigningKey   *ecdsa.PublicKey // Mattermost: AsymmetricSigningPublicKey, checks each command's trigger_id
	Channels     []string         // ids commands may come from (Mattermost channels, Zulip streams)
	Users        []string         // ids that may start scans
}

var (
	mmID     = regexp.MustCompile(`^[a-z0-9]{26}$`)
	zulipKey = regexp.MustCompile(`^[A-Za-z0-9]{32}$`)
	zulipID  = regexp.MustCompile(`^[1-9][0-9]{0,15}$`)
	zulipBot = regexp.MustCompile(`^[^\s:@]+@[^\s:@]+$`) // no ':' (Basic auth) or spaces
)

// chatSettings are every BERITE_CHAT_* setting, each refused without BERITE_CHAT.
var chatSettings = []string{"BERITE_CHAT_URL", "BERITE_CHAT_CA_FILE", "BERITE_CHAT_ALERT_TOKEN", "BERITE_CHAT_ALERT_BOT",
	"BERITE_CHAT_ALERT_CHANNEL", "BERITE_CHAT_COMMAND_TOKEN", "BERITE_CHAT_SIGNING_KEY", "BERITE_CHAT_CHANNELS", "BERITE_CHAT_USERS"}

// NewChat reads and checks BERITE_CHAT and every BERITE_CHAT_* setting this role was given (compose and the chart
// give the alert settings to the worker only, the command settings to the api only). The CA is ChatCA's.
func NewChat(getenv func(string) string) (Chat, error) {
	server := getenv("BERITE_CHAT")
	if server == "" {
		for _, k := range chatSettings {
			if getenv(k) != "" {
				return Chat{}, errors.New(k + " needs BERITE_CHAT: set it to mattermost, zulip or matrix, or leave every BERITE_CHAT_* setting empty")
			}
		}
		return Chat{}, nil
	}
	mm := server == "mattermost"
	if !mm && server != "zulip" && server != "matrix" {
		return Chat{}, errors.New("BERITE_CHAT: want mattermost, zulip or matrix, or empty for no chat")
	}
	if getenv("BERITE_CHAT_URL") == "" {
		return Chat{}, errors.New("BERITE_CHAT_URL is required with BERITE_CHAT: the chat server's https://<host>[:port]")
	}
	h, err := forgeHost("chat", "BERITE_CHAT_URL", getenv("BERITE_CHAT_URL"), "")
	if err != nil {
		return Chat{}, err
	}
	c := Chat{Server: server, URL: h.Web, Host: h.Host, AlertToken: getenv("BERITE_CHAT_ALERT_TOKEN"), AlertBot: getenv("BERITE_CHAT_ALERT_BOT"),
		AlertChannel: getenv("BERITE_CHAT_ALERT_CHANNEL"), CommandToken: getenv("BERITE_CHAT_COMMAND_TOKEN")}
	if server == "matrix" {
		return matrixSettings(getenv, c)
	}
	id, key, ids := zulipID, zulipKey, "Zulip %s ids (numbers)"
	alertKey, commandKey := "the incoming-webhook bot's API key, 32 letters and digits", "the outgoing-webhook bot's token, 32 letters and digits"
	if mm {
		id, key, ids = mmID, mmID, "Mattermost %s ids (26 lower-case letters and digits)"
		alertKey, commandKey = "the incoming webhook's key, the 26 lower-case letters and digits at the end of its URL", "the slash command's token, 26 lower-case letters and digits"
		for _, k := range []string{"BERITE_CHAT_ALERT_BOT", "BERITE_CHAT_ALERT_CHANNEL"} {
			if getenv(k) != "" {
				return Chat{}, errors.New(k + " is for Zulip: a Mattermost incoming webhook posts only to its own channel; leave it empty")
			}
		}
	} else if getenv("BERITE_CHAT_SIGNING_KEY") != "" {
		return Chat{}, errors.New("BERITE_CHAT_SIGNING_KEY is for Mattermost: Zulip signs nothing; leave it empty")
	}
	switch {
	case c.AlertToken != "" && !key.MatchString(c.AlertToken):
		return Chat{}, errors.New("BERITE_CHAT_ALERT_TOKEN: want " + alertKey)
	case c.AlertToken != "" && !mm && c.AlertBot == "":
		return Chat{}, errors.New("BERITE_CHAT_ALERT_BOT is required with BERITE_CHAT_ALERT_TOKEN on Zulip: the incoming-webhook bot's email")
	case c.AlertBot != "" && (!zulipBot.MatchString(c.AlertBot) || len(c.AlertBot) > 254):
		return Chat{}, errors.New("BERITE_CHAT_ALERT_BOT: want the bot's email, e.g. berite-alerts-bot@chat.example.org")
	case c.AlertToken != "" && !mm && c.AlertChannel == "":
		return Chat{}, errors.New("BERITE_CHAT_ALERT_CHANNEL is required with BERITE_CHAT_ALERT_TOKEN on Zulip: the stream's name")
	case c.AlertChannel != "" && (utf8.RuneCountInString(c.AlertChannel) > 60 || Inert(c.AlertChannel, 60) != c.AlertChannel || strings.TrimSpace(c.AlertChannel) != c.AlertChannel):
		return Chat{}, errors.New("BERITE_CHAT_ALERT_CHANNEL: want a stream name of at most 60 characters")
	case c.CommandToken != "" && !key.MatchString(c.CommandToken):
		return Chat{}, errors.New("BERITE_CHAT_COMMAND_TOKEN: want " + commandKey)
	}
	what := fmt.Sprintf(ids, map[bool]string{true: "channel", false: "stream"}[mm])
	if c.Channels, err = chatList(getenv, "BERITE_CHAT_CHANNELS", id, what); err != nil {
		return Chat{}, err
	}
	if c.Users, err = chatList(getenv, "BERITE_CHAT_USERS", id, fmt.Sprintf(ids, "user")); err != nil {
		return Chat{}, err
	}
	if k := getenv("BERITE_CHAT_SIGNING_KEY"); k != "" {
		der, err := base64.StdEncoding.DecodeString(k)
		pub, perr := x509.ParsePKIXPublicKey(der)
		ec, ok := pub.(*ecdsa.PublicKey)
		if err != nil || perr != nil || !ok || ec.Curve != elliptic.P256() {
			return Chat{}, errors.New("BERITE_CHAT_SIGNING_KEY: want Mattermost's AsymmetricSigningPublicKey (base64 of an ECDSA P-256 public key)")
		}
		c.SigningKey = ec
	}
	if c.CommandToken != "" && len(c.Channels) == 0 {
		return Chat{}, errors.New("BERITE_CHAT_CHANNELS is required with BERITE_CHAT_COMMAND_TOKEN: the ids of the channels commands may come from")
	}
	if c.CommandToken != "" && mm && c.SigningKey == nil {
		return Chat{}, errors.New("BERITE_CHAT_SIGNING_KEY is required with BERITE_CHAT_COMMAND_TOKEN on Mattermost: AsymmetricSigningPublicKey from " +
			c.URL + "/api/v4/config/client?format=old")
	}
	return c, nil
}

// ChatCA reads BERITE_CHAT_CA_FILE (worker): trusted for the chat server only.
func ChatCA(getenv func(string) string, c *Chat) error {
	f := getenv("BERITE_CHAT_CA_FILE")
	if f == "" {
		return nil
	}
	cl, err := caClient("BERITE_CHAT_CA_FILE", f)
	if err != nil {
		return err
	}
	c.client = cl
	return nil
}

// chatList reads a comma list setting whose every item matches re; want names the items in the error.
func chatList(getenv func(string) string, setting string, re *regexp.Regexp, want string) ([]string, error) {
	if getenv(setting) == "" {
		return nil, nil
	}
	out := strings.Split(getenv(setting), ",")
	for i := range out {
		if out[i] = strings.TrimSpace(out[i]); !re.MatchString(out[i]) {
			return nil, errors.New(setting + ": want a comma list of " + want)
		}
	}
	return out, nil
}

// outbound is GET /v1/outbound's line for alerts: git-api-proxy's feedback role allows exactly this host:port.
func (c Chat) outbound(tokenSet bool) []destination {
	if c.URL == "" || !tokenSet {
		return nil
	}
	return []destination{{Host: c.Host, Feature: map[string]string{"mattermost": "Chat alerts (Mattermost)", "zulip": "Chat alerts (Zulip)",
		"matrix": "Chat alerts and commands (Matrix)"}[c.Server]}}
}

// chatAlertSQL (SQL; $1 scan) are the scan's new critical and high findings that are still open: first seen in it,
// or fixed before and back in it. last_seen_scan_id is never below either id, and it is indexed.
const chatAlertSQL = `FROM finding WHERE last_seen_scan_id >= $1 AND status = 'open' AND severity IN ('critical', 'high')
	AND (first_seen_scan_id = $1 OR reopened_scan_id = $1)`

// chatAlert is the alert for a done scan of no PR/MR: "" when it has nothing new any more, or is gone. The same
// Markdown for both servers; every scanned value is a code span (mdText), the only link is BERITE_PUBLIC_URL's.
func (s *Service) chatAlert(ctx context.Context, scanID int64) (string, error) {
	var sc scanRow
	err := sc.scan(s.Pool.QueryRow(ctx, `SELECT `+scanCols+` FROM scan WHERE id = $1 AND status = 'done' AND pr IS NULL`, scanID), s.realRoot(), 0, nil, nil)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	rows, _ := s.Pool.Query(ctx, `SELECT id, coalesce(reopened_scan_id = $1, false), count(*) OVER () `+chatAlertSQL+`
		ORDER BY array_position(ARRAY['critical', 'high'], severity), id LIMIT 5`, scanID)
	type top struct {
		id   int64
		back bool
	}
	var tops []top
	var t top
	var n int
	if _, err := pgx.ForEachRow(rows, []any{&t.id, &t.back, &n}, func() error { tops = append(tops, t); return nil }); err != nil || n == 0 {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[Berite scan %d] **%d new critical or high finding%s** in %s\n\n| Severity | Finding | Where |\n|---|---|---|\n",
		scanID, n, map[bool]string{true: "", false: "s"}[n == 1], chatAsset(&sc))
	for _, t := range tops {
		var f findingRow
		if err := f.scan(s.Pool.QueryRow(ctx, `SELECT `+findingCols+` FROM finding f WHERE f.id = $1`, t.id)); err != nil {
			return "", err
		}
		sev := f.Severity
		if t.back {
			sev += " (back)"
		}
		fmt.Fprintf(&b, "| %s | %s | %s |\n", sev, mdText(findingTitle(f.Kind, f.RuleID, f.Title, deref(f.PURL)), 120), mdText(opLocation(&f), 120))
	}
	if n > len(tops) {
		fmt.Fprintf(&b, "\nand %d more.\n", n-len(tops)) // a blank line first: a text line right after a table is one more row
	}
	b.WriteString("\n" + s.chatScanLink(scanID))
	return b.String(), nil
}

// chatAsset is what a scan scanned, as code spans: the repo and its ref, the DAST target, the image, the cloud
// provider, or the folder (relative to BERITE_SCAN_ROOT) or upload.
func chatAsset(sc *scanRow) string {
	switch {
	case sc.Repo != nil:
		return mdText(*sc.Repo, 120) + " at " + mdText(deref(sc.Ref), 60)
	case sc.Target != nil:
		return mdText(*sc.Target, 120)
	case sc.Image != nil:
		return mdText(*sc.Image, 120)
	case sc.Cloud != nil:
		return mdText(*sc.Cloud, 120)
	}
	return mdText(deref(sc.Path), 120)
}

// chatScanLink is the scan's link in the app (BERITE_PUBLIC_URL), or plain text without it.
func (s *Service) chatScanLink(id int64) string {
	if s.PublicURL == "" {
		return fmt.Sprintf("Scan %d in Berite", id)
	}
	return fmt.Sprintf("[Open scan %d in Berite](%s/app/#/scans/%d)", id, s.PublicURL, id)
}

// chatMsg is a message for chat_state and the log: the token hidden (before any cut can split it), inert, ≤ 300 runes.
func (s *Service) chatMsg(m string) string {
	return cut(redact(Inert(hide(m, s.Chat.AlertToken), 2000)), 300)
}

// chatSend posts text: Mattermost to its incoming webhook ({"text"} only: never channel, username, icon_url, props or
// attachments), Zulip as its incoming-webhook bot to the stream, topic "Berite alerts". It returns an error class from
// the contract and the chat server's own words ("" = sent).
func (s *Service) chatSend(ctx context.Context, text string) (class, msg string) {
	c := &s.Chat
	var req *http.Request
	var err error
	if c.Server == "mattermost" {
		b, _ := json.Marshal(map[string]string{"text": text})
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, c.URL+"/hooks/"+c.AlertToken, bytes.NewReader(b))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
	} else {
		form := url.Values{"type": {"stream"}, "to": {c.AlertChannel}, "topic": {"Berite alerts"}, "content": {text}}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, c.URL+"/api/v1/messages", strings.NewReader(form.Encode()))
		if err == nil {
			req.SetBasicAuth(c.AlertBot, c.AlertToken)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		return "chat_error", s.chatMsg(err.Error())
	}
	req.Header.Set("User-Agent", "berite")
	resp, err := s.chatClient().Do(req)
	if err != nil {
		class, msg = chatErr(err)
		return class, s.chatMsg(msg)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 == 2 {
		return "", ""
	}
	var e struct{ Message, Msg string } // Mattermost's and Zulip's error fields
	json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&e)
	class = map[int]string{400: "chat_rejected", 401: "chat_auth", 403: "chat_auth", 404: "chat_rejected"}[resp.StatusCode]
	if class == "" {
		class = "chat_error"
	}
	if msg = e.Message + e.Msg; msg == "" {
		msg = resp.Status
	}
	return class, s.chatMsg(msg)
}

// chatErr is the class and words of a request that got no answer: chat_cert, or chat_unreachable (DNS, connect,
// timeout, the proxy's 403).
func chatErr(err error) (class, msg string) {
	if errors.As(err, new(*tls.CertificateVerificationError)) {
		return "chat_cert", "the chat server's certificate isn't trusted: set BERITE_CHAT_CA_FILE"
	}
	if ue := (*url.Error)(nil); errors.As(err, &ue) { // the cause, not the URL (Mattermost's has the key)
		err = ue.Err
	}
	return "chat_unreachable", err.Error()
}

// chatPost posts text where alerts go. On Matrix, the same txn posts once.
func (s *Service) chatPost(ctx context.Context, txn, text string) (class, msg string) {
	if s.Chat.Server == "matrix" {
		return s.matrixAlert(ctx, txn, text)
	}
	return s.chatSend(ctx, text)
}

// RunChatAlert is the queue handler for ChatAlertJob: it posts the scan's alert and stores the outcome. Refusals a
// retry can't fix (chat_auth, chat_rejected, chat_cert; Matrix: chat_encrypted, chat_not_joined) aren't retried; the
// rest get the queue's attempts.
func (s *Service) RunChatAlert(ctx context.Context, payload []byte) error {
	var p struct {
		ScanID int64 `json:"scan_id"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return fmt.Errorf("%w: %v", queue.ErrNoRetry, err)
	}
	if !s.Chat.alertsOn() { // alerts turned off after the scan was queued
		return nil
	}
	text, err := s.chatAlert(ctx, p.ScanID)
	if err != nil || text == "" {
		return err
	}
	sctx, cancel := context.WithTimeout(ctx, time.Minute)
	class, msg := s.chatPost(sctx, "berite-alert-"+strconv.FormatInt(p.ScanID, 10), text)
	cancel()
	slog.Info("chat alert", "scan", p.ScanID, "outcome", map[bool]string{true: "sent", false: class}[class == ""], "message", msg)
	octx, ocancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second) // store it even at the lease's end
	defer ocancel()
	if _, err := s.Pool.Exec(octx, `INSERT INTO chat_state (id, token_set, last_scan_id, last_status, last_error, last_message, last_at, last_server)
		VALUES (1, true, $1, CASE WHEN $2 = '' THEN 'sent' ELSE 'failed' END, NULLIF($2, ''), NULLIF($3, ''), now(), $4)
		ON CONFLICT (id) DO UPDATE SET token_set = true, last_scan_id = EXCLUDED.last_scan_id, last_status = EXCLUDED.last_status,
		last_error = EXCLUDED.last_error, last_message = EXCLUDED.last_message, last_at = EXCLUDED.last_at, last_server = EXCLUDED.last_server, updated_at = now()`,
		p.ScanID, class, msg, s.Chat.Server+" "+s.Chat.Host); err != nil {
		// the send's outcome stands: an error here would retry a sent alert and post it twice
		slog.Error("chat alert outcome not stored", "scan", p.ScanID, "err", err)
	}
	if class == "" {
		return nil
	}
	err = errors.New(class + ": " + msg)
	if class == "chat_auth" || class == "chat_rejected" || class == "chat_cert" || class == "chat_encrypted" || class == "chat_not_joined" {
		err = fmt.Errorf("%w: %v", queue.ErrNoRetry, err)
	}
	return err
}

// ReportChat records whether this worker has the alert token and (Matrix) an alert room: the api sees neither.
func (s *Service) ReportChat(ctx context.Context) error {
	if s.Chat.Server == "" {
		return nil
	}
	_, err := s.Pool.Exec(ctx, `INSERT INTO chat_state (id, token_set, alert_room) VALUES (1, $1, $2)
		ON CONFLICT (id) DO UPDATE SET token_set = EXCLUDED.token_set, alert_room = EXCLUDED.alert_room, updated_at = now()`,
		s.Chat.AlertToken != "", s.Chat.AlertChannel != "")
	return err
}

// alertsOn: this worker sends alerts (the token; on Matrix also a room to send them to).
func (c *Chat) alertsOn() bool {
	return c.AlertToken != "" && (c.Server != "matrix" || c.AlertChannel != "")
}

// ChatInfo handles GET /v1/chat: {"server": null} while BERITE_CHAT is unset; else the server, its host, alerts
// (on = the worker has the token; token_set null before a worker reported; the last alert to this server or null) and
// commands (on = the api has the command token; how many channels and users are listed). Never an id or a token. Matrix:
// alerts on = the worker has the token and an alert room, commands on = it has the token and rooms are listed (its sync
// loop reads them), and "sync" is the loop's last answered sync and its current problem.
func (s *Service) ChatInfo(w http.ResponseWriter, r *http.Request) {
	if s.Chat.Server == "" {
		web.JSON(w, http.StatusOK, map[string]any{"server": nil})
		return
	}
	var tokenSet, alertRoom *bool
	var scanID *int64
	var status, class, msg, syncErr, syncMsg *string
	var at, syncAt *time.Time
	var here bool // the last alert went to this server, not to the one before it
	err := s.Pool.QueryRow(r.Context(), `SELECT token_set, last_scan_id, last_status, last_error, last_message, last_at,
		alert_room, sync_at, sync_error, sync_message, coalesce(last_server = $1, false) FROM chat_state WHERE id = 1`, s.Chat.Server+" "+s.Chat.Host).
		Scan(&tokenSet, &scanID, &status, &class, &msg, &at, &alertRoom, &syncAt, &syncErr, &syncMsg, &here)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		slog.Error("chat state", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	var last any
	if scanID != nil && here {
		last = map[string]any{"scan_id": scanID, "status": status, "error": class, "message": msg, "at": at}
	}
	token := tokenSet != nil && *tokenSet
	out := map[string]any{"server": s.Chat.Server, "host": s.Chat.Host,
		"alerts":   map[string]any{"on": token, "token_set": tokenSet, "last": last},
		"commands": map[string]any{"on": s.Chat.CommandToken != "", "channels": len(s.Chat.Channels), "users": len(s.Chat.Users)}}
	if s.Chat.Server == "matrix" {
		out["alerts"].(map[string]any)["on"] = token && alertRoom != nil && *alertRoom
		out["commands"].(map[string]any)["on"] = token && len(s.Chat.Channels) > 0
		out["sync"] = map[string]any{"at": syncAt, "error": syncErr, "message": syncMsg}
	}
	web.JSON(w, http.StatusOK, out)
}

// MattermostHook handles POST /v1/hooks/mattermost, the slash command /berite. 404 unless BERITE_CHAT=mattermost and
// BERITE_CHAT_COMMAND_TOKEN are set; 401 bad token (the header, constant-time, before the body is read); 401 bad
// trigger unless trigger_id is Mattermost's signature (BERITE_CHAT_SIGNING_KEY) over this user and channel, less than
// a minute old. Every command outcome, refusals too, is 200 + an ephemeral reply: only the caller sees it, and an
// in_channel one would post as the caller (and notify). response_url is never called.
func (s *Service) MattermostHook(w http.ResponseWriter, r *http.Request) {
	c := &s.Chat
	if c.Server != "mattermost" || c.CommandToken == "" {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Token "+c.CommandToken)) != 1 {
		web.JSON(w, http.StatusUnauthorized, map[string]string{"error": "bad token"})
		return
	}
	body, ok := hookBody(w, r)
	if !ok {
		return
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "invalid form body"})
		return
	}
	user, channel := form.Get("user_id"), form.Get("channel_id")
	client, ok := mmTrigger(c.SigningKey, form.Get("trigger_id"), user, channel, time.Now())
	if !ok {
		slog.Warn("chat command refused: trigger_id isn't Mattermost's signature for this user and channel, or is over a minute old")
		web.JSON(w, http.StatusUnauthorized, map[string]string{"error": "bad trigger"})
		return
	}
	reply, _ := s.chatCommand(r.Context(), "mattermost", user, channel, false, client, body, form.Get("text"))
	web.JSON(w, http.StatusOK, map[string]string{"response_type": "ephemeral", "text": reply})
}

// mmTrigger checks a slash command's trigger_id: base64 of "<client id>:<user id>:<ms epoch>:<channel id>:" and the
// server's ECDSA P-256 signature (ASN.1, base64) over its SHA-256. It returns the client id (the delivery id) when
// the signature holds, the user and channel are the form's and the time is within a minute of now.
func mmTrigger(key *ecdsa.PublicKey, trigger, user, channel string, now time.Time) (string, bool) {
	raw, err := base64.StdEncoding.DecodeString(trigger)
	i := bytes.LastIndexByte(raw, ':')
	if err != nil || key == nil || i < 0 {
		return "", false
	}
	sig, err := base64.StdEncoding.DecodeString(string(raw[i+1:]))
	f := strings.Split(string(raw[:i]), ":")
	if err != nil || len(f) != 4 || f[0] == "" || len(f[0]) > 200 || user == "" || f[1] != user || channel == "" || f[3] != channel {
		return "", false
	}
	ms, err := strconv.ParseInt(f[2], 10, 64)
	if d := now.Sub(time.UnixMilli(ms)); err != nil || d > time.Minute || d < -time.Minute {
		return "", false
	}
	sum := sha256.Sum256(raw[:i+1])
	return f[0], ecdsa.VerifyASN1(key, sum[:], sig)
}

// ZulipHook handles POST /v1/hooks/zulip, the outgoing-webhook bot (a mention in a stream, or a direct message). 404
// unless BERITE_CHAT=zulip and BERITE_CHAT_COMMAND_TOKEN are set. The token is in the body, so the body is read in a
// hook slot (429 when they are busy) before the constant-time check (401 bad token). Zulip signs nothing: whoever
// has the token can claim any sender_id, so the reverse proxy must take this route only from the Zulip server. The
// reply ({"content"}) is posted by the bot into the topic; a replayed scan command gets {"response_not_required"}.
func (s *Service) ZulipHook(w http.ResponseWriter, r *http.Request) {
	c := &s.Chat
	if c.Server != "zulip" || c.CommandToken == "" {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	body, ok := slotBody(w, r)
	if !ok {
		return
	}
	var ev struct {
		Token   string
		Data    string
		Message struct {
			ID       int64
			SenderID int64 `json:"sender_id"`
			Type     string
			StreamID int64 `json:"stream_id"`
		}
	}
	if err := json.Unmarshal(body, &ev); err != nil {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if subtle.ConstantTimeCompare([]byte(ev.Token), []byte(c.CommandToken)) != 1 {
		web.JSON(w, http.StatusUnauthorized, map[string]string{"error": "bad token"})
		return
	}
	if ev.Message.ID < 1 || ev.Message.SenderID < 1 {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "message without an id or a sender_id"})
		return
	}
	channel := ""
	if ev.Message.Type == "stream" {
		channel = strconv.FormatInt(ev.Message.StreamID, 10)
	}
	reply, replay := s.chatCommand(r.Context(), "zulip", strconv.FormatInt(ev.Message.SenderID, 10), channel, ev.Message.Type == "private",
		strconv.FormatInt(ev.Message.ID, 10), body, zulipText(ev.Data))
	if replay {
		web.JSON(w, http.StatusOK, map[string]bool{"response_not_required": true})
		return
	}
	web.JSON(w, http.StatusOK, map[string]string{"content": reply})
}

// zulipText is a message without the mention of the bot it starts with (@**Berite**, @_**Berite**, @**Berite|12**).
func zulipText(s string) string {
	s = strings.TrimSpace(s)
	for _, p := range []string{"@**", "@_**"} {
		if rest, ok := strings.CutPrefix(s, p); ok {
			if _, after, ok := strings.Cut(rest, "**"); ok {
				return after
			}
		}
	}
	return s
}

// chatLimit is the commands' rate limit, in the api's memory: per provider 60 commands a minute, per chat user 10
// commands and 1 scan a minute.
// shortcut: per api process and reset on restart; move it to the database if the chart runs several api replicas.
var chatLimit = &chatLimiter{users: map[string]*chatUse{}}

type chatLimiter struct {
	mu    sync.Mutex
	users map[string]*chatUse
}

type chatUse struct {
	at   []time.Time // the last minute's commands
	scan time.Time
}

// allow records a command of user ("<provider>:<id>", a scan or not) at now and returns "" or the refusal to answer
// with. The provider's 60 a minute come first: Zulip's sender_id is unsigned, so forged ids would dodge a per-user
// limit alone. Only accepted commands add keys, so the map grows by at most 60 a minute per provider and the sweep
// at 10,000 keys is rare.
func (l *chatLimiter) allow(user string, scan bool, now time.Time) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.users) > 10000 { // drop whoever sent nothing in the last minute
		for k, u := range l.users {
			if len(u.at) == 0 || now.Sub(u.at[len(u.at)-1]) > time.Minute {
				delete(l.users, k)
			}
		}
	}
	provider, _, _ := strings.Cut(user, ":")
	p, u := l.use("*"+provider, now), l.use(user, now) // "*" is in no chat id
	switch {
	case len(p.at) >= 60:
		return "Slow down: Berite takes at most 60 chat commands a minute in total."
	case len(u.at) >= 10:
		return "Slow down: at most 10 commands a minute."
	}
	if wait := time.Minute - now.Sub(u.scan); scan && wait > 0 {
		return fmt.Sprintf("One scan a minute: try again in %d s.", int(wait.Seconds())+1)
	}
	p.at, u.at = append(p.at, now), append(u.at, now)
	l.users["*"+provider], l.users[user] = p, u
	if scan {
		u.scan = now
	}
	return ""
}

// use is key's record with only the last minute's commands; a new one isn't in the map until allow accepts.
func (l *chatLimiter) use(key string, now time.Time) *chatUse {
	u := l.users[key]
	if u == nil {
		return &chatUse{}
	}
	u.at = slices.DeleteFunc(u.at, func(t time.Time) bool { return now.Sub(t) >= time.Minute })
	return u
}

// chatCommand runs one command (help, status, scan) from user in channel, or in a direct message (dm, Zulip), and
// returns the reply. replay: a scan command whose delivery (an id: Mattermost's client trigger id, Zulip's message id;
// and body) was seen before. Users and channels are ids, never names, which users can change. Berite doesn't know the
// person behind an id: all of them act as the chat, with a Member's rights.
func (s *Service) chatCommand(ctx context.Context, provider, user, channel string, dm bool, delivery string, body []byte, text string) (reply string, replay bool) {
	ctx = auth.With(ctx, auth.Person{Name: "chat", Role: "member", Via: "chat"})
	listed := slices.Contains(s.Chat.Users, user)
	switch {
	case dm && !listed:
		return "Berite answers direct messages only from the users in BERITE_CHAT_USERS.", false
	case !dm && !slices.Contains(s.Chat.Channels, channel):
		return "Berite takes no commands in this channel: its id isn't in BERITE_CHAT_CHANNELS.", false
	}
	f := strings.Fields(text)
	if len(f) == 0 {
		f = []string{"help"}
	}
	cmd := strings.ToLower(f[0])
	if !auth.From(ctx).May(s.ChatRoles[cmd]) {
		cmd = "help"
	}
	if cmd == "scan" && listed { // a replay answers with the scan it got, even within the minute
		var id int64
		sum := sha256.Sum256(body)
		if err := s.Pool.QueryRow(ctx, `SELECT scan_id FROM hook_delivery WHERE provider = $1 AND (delivery = $2 OR body_sha256 = $3) AND scan_id IS NOT NULL`,
			provider, delivery, sum[:]).Scan(&id); err == nil {
			return fmt.Sprintf("Scan %d was queued for this command already.", id), true
		}
	}
	if no := chatLimit.allow(provider+":"+user, cmd == "scan" && listed, time.Now()); no != "" {
		return no, false
	}
	switch {
	case cmd == "status" && len(f) == 2:
		return s.chatStatus(ctx, f[1]), false
	case cmd == "scan" && len(f) == 2 && !listed:
		return "Only the users in BERITE_CHAT_USERS may start scans.", false
	case cmd == "scan" && len(f) == 2:
		return s.chatScan(ctx, provider, delivery, body, f[1])
	}
	how := map[string]string{"mattermost": "type /berite and ", "zulip": "mention me with ", "matrix": "type !berite and "}[provider]
	return "Berite commands (" + how + "one of these):\n" +
		"- `status <scan id>` or `status <repo>`: the state of a repository scan, or of the repository's last one\n" +
		"- `scan <repo>`: scan the repository's default branch now (users in BERITE_CHAT_USERS only)\n" +
		"- `help`: this list\n\n" +
		"`<repo>` is a registered repository's id or its path, like `team/app`.", false
}

// chatRepoArg is what a <repo> may look like: an id, or the path of a registered repo's URL. Never a URL.
var chatRepoArg = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_./-]{0,199}$`)

// chatRepo finds the registered repo arg names (its id, or its URL's path, case-insensitive); else id 0 and the reply.
func (s *Service) chatRepo(ctx context.Context, arg string) (int64, string, string) {
	none := "No registered repository matches " + mdText(arg, 60) + "."
	if !chatRepoArg.MatchString(arg) {
		return 0, "", none
	}
	q, v := `SELECT id, url FROM repo WHERE lower(substring(url from '^https://[^/]+/(.*)$')) = lower($1) ORDER BY id`, any(strings.TrimSuffix(strings.Trim(arg, "/"), ".git"))
	if n, err := strconv.ParseInt(arg, 10, 64); err == nil {
		q, v = `SELECT id, url FROM repo WHERE id = $1`, n
	}
	rows, _ := s.Pool.Query(ctx, q, v)
	var ids []string
	var id int64
	var url string
	if _, err := pgx.ForEachRow(rows, []any{&id, &url}, func() error { ids = append(ids, strconv.FormatInt(id, 10)); return nil }); err != nil {
		slog.Error("chat command repo", "err", err)
		return 0, "", "Berite couldn't read its repositories; see its log."
	}
	switch len(ids) {
	case 0:
		return 0, "", none
	case 1:
		return id, url, ""
	}
	return 0, "", "More than one registered repository has that path: use the id, one of " + strings.Join(ids, ", ") + "."
}

// chatScan queues a scan of the default branch (HEAD) of the registered repo arg names, as a push webhook would (a
// queued HEAD scan is reused, maxQueuedHooks refuse, a replayed delivery gets the scan it got then).
func (s *Service) chatScan(ctx context.Context, provider, delivery string, body []byte, arg string) (string, bool) {
	repoID, url, no := s.chatRepo(ctx, arg)
	if repoID == 0 {
		return no, false
	}
	_, id, fresh, err := s.hookQueue(ctx, "scan.start", sender{kind: provider}, &delivery, sha256.Sum256(body), "HEAD", nil, "", false, `SELECT id, url FROM repo WHERE id = $1`, repoID)
	switch {
	case errors.Is(err, errHookSeen):
		slog.Info("chat command already seen", "provider", provider, "repo", repoID, "scan", id)
		return fmt.Sprintf("Scan %d was queued for this command already.", id), true
	case errors.Is(err, errHookFull):
		return fmt.Sprintf("%s already has %d queued scans: try again later.", mdText(url, 120), maxQueuedHooks), false
	case errors.Is(err, pgx.ErrNoRows):
		return "No registered repository matches " + mdText(arg, 60) + ".", false // deleted meanwhile
	case err != nil:
		slog.Error("chat command scan", "provider", provider, "err", err)
		return "Berite couldn't queue the scan; see its log.", false
	case !fresh:
		return fmt.Sprintf("Scan %d of %s is already queued.", id, mdText(url, 120)), false
	}
	slog.Info("chat command scan queued", "provider", provider, "repo", repoID, "scan", id)
	return fmt.Sprintf("Scan %d of %s queued.\n%s", id, mdText(url, 120), s.chatScanLink(id)), false
}

// chatStatus answers status <scan id> (a repository scan only: other scans' folders, images, DAST targets and cloud
// accounts stay out of chat) or status <repo> (its last scan that isn't a PR/MR's): numbers and Berite's words only.
func (s *Service) chatStatus(ctx context.Context, arg string) string {
	q, v := `SELECT `+scanCols+` FROM scan WHERE id = $1`, any(nil)
	if n, err := strconv.ParseInt(arg, 10, 64); err == nil && n > 0 {
		v = n
	} else {
		repoID, _, no := s.chatRepo(ctx, arg)
		if repoID == 0 {
			return no
		}
		q, v = `SELECT `+scanCols+` FROM scan WHERE repo_id = $1 AND pr IS NULL ORDER BY id DESC LIMIT 1`, repoID
	}
	var sc scanRow
	err := sc.scan(s.Pool.QueryRow(ctx, q, v), "", 0, nil, nil)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return "No such scan."
	case err != nil:
		slog.Error("chat command status", "err", err)
		return "Berite couldn't read the scan; see its log."
	case sc.RepoID == nil || sc.Repo == nil:
		return fmt.Sprintf("Scan %d isn't a repository scan.", sc.ID)
	}
	// shortcut: open counts are the findings no later scan saw again, exact for the repo's last scan; store
	// per-severity counts on the scan if older scans' numbers matter
	rows, _ := s.Pool.Query(ctx, `SELECT severity, count(*) FILTER (WHERE last_seen_scan_id = $1),
		count(*) FILTER (WHERE first_seen_scan_id = $1 OR reopened_scan_id = $1)
		FROM finding WHERE last_seen_scan_id >= $1 AND status = 'open' GROUP BY severity`, sc.ID)
	open, fresh := map[string]int{}, map[string]int{}
	var sev string
	var o, n int
	if _, err := pgx.ForEachRow(rows, []any{&sev, &o, &n}, func() error { open[sev], fresh[sev] = o, n; return nil }); err != nil {
		slog.Error("chat command status", "err", err)
		return "Berite couldn't read the scan; see its log."
	}
	counts := func(m map[string]int) string {
		out := make([]string, len(severities))
		for i, s := range severities {
			out[i] = s + " " + strconv.Itoa(m[s])
		}
		return strings.Join(out, ", ")
	}
	state := sc.Status
	if sc.Error != nil {
		state += " (" + mdText(*sc.Error, 60) + ")"
	}
	when := func(t *time.Time) string {
		if t == nil {
			return "not yet"
		}
		return t.UTC().Format("2006-01-02 15:04 UTC")
	}
	pr := ""
	if sc.PR != nil {
		pr = fmt.Sprintf(" (PR/MR %d)", *sc.PR)
	}
	return fmt.Sprintf("**Scan %d** of %s at %s%s: %s\nOpen: %s\nNew: %s\nStarted %s, finished %s.\n%s", sc.ID, mdText(*sc.Repo, 120),
		mdText(deref(sc.Ref), 60), pr, state, counts(open), counts(fresh), when(sc.StartedAt), when(sc.FinishedAt), s.chatScanLink(sc.ID))
}
