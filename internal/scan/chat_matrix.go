package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/berite-dev/berite/internal/jsonstream"
)

// Matrix (BERITE_CHAT=matrix): one bot account's access token, in the worker only, sends the alerts and reads the
// commands. Alerts are v1's chat.alert job, PUT as m.notice with transaction id berite-alert-<scan>, so a retry never
// posts twice. Commands: the worker long-polls /sync through git-api-proxy (nothing inbound) and answers in the room.
// The homeserver sets each event's sender from its own token, so ids are trusted; listed users must be on the bot's
// own server, whose admin is the only one who can act as them.

var (
	mxToken = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]{16,}$`) // and at most 1024: RE2 counts to 1000
	mxRoom  = regexp.MustCompile(`^![!-+\--~]{1,254}$`)       // printable, no comma: the settings are comma lists
	mxUser  = regexp.MustCompile(`^@[a-z0-9._=/+-]+:[^\s,]+$`)
)

// matrixSettings checks the Matrix rules of every BERITE_CHAT_* setting this role was given (c: NewChat's).
func matrixSettings(getenv func(string) string, c Chat) (Chat, error) {
	for _, no := range [][2]string{
		{"BERITE_CHAT_ALERT_BOT", "BERITE_CHAT_ALERT_BOT is for Zulip: on Matrix, Berite posts as the bot BERITE_CHAT_ALERT_TOKEN belongs to; leave it empty"},
		{"BERITE_CHAT_COMMAND_TOKEN", "BERITE_CHAT_COMMAND_TOKEN: Matrix needs no command token: the worker reads commands with BERITE_CHAT_ALERT_TOKEN; leave it empty"},
		{"BERITE_CHAT_SIGNING_KEY", "BERITE_CHAT_SIGNING_KEY is for Mattermost: a Matrix homeserver sets each command's sender itself; leave it empty"},
	} {
		if getenv(no[0]) != "" {
			return Chat{}, errors.New(no[1])
		}
	}
	if c.AlertToken != "" && (!mxToken.MatchString(c.AlertToken) || len(c.AlertToken) > 1024) {
		return Chat{}, errors.New("BERITE_CHAT_ALERT_TOKEN: want the Matrix bot's access token (16 to 1024 letters, digits and . _ ~ + / = -)")
	}
	if c.AlertChannel != "" && !mxRoom.MatchString(c.AlertChannel) {
		return Chat{}, errors.New("BERITE_CHAT_ALERT_CHANNEL: want the alert room's id, like !abc123:example.org (Element: Room settings, Advanced)")
	}
	list := func(setting string, re *regexp.Regexp, what string) ([]string, error) {
		if getenv(setting) == "" {
			return nil, nil
		}
		out := strings.Split(getenv(setting), ",")
		for i := range out {
			if out[i] = strings.TrimSpace(out[i]); !re.MatchString(out[i]) {
				return nil, errors.New(setting + ": want a comma list of Matrix " + what)
			}
		}
		return out, nil
	}
	var err error
	if c.Channels, err = list("BERITE_CHAT_CHANNELS", mxRoom, "room ids, like !abc123:example.org"); err != nil {
		return Chat{}, err
	}
	if c.Users, err = list("BERITE_CHAT_USERS", mxUser, "user ids, like @alice:example.org"); err != nil {
		return Chat{}, err
	}
	return c, nil
}

// matrixPoll is how long one /sync waits for events (its client waits twice that); matrixBackoff is the first wait
// after an error, doubling to 60 times it. Variables for the tests.
var matrixPoll, matrixBackoff = 30 * time.Second, 5 * time.Second

// chatClient is the worker's client for the chat server: through HTTPS_PROXY (git-api-proxy), with the CA if set.
func (s *Service) chatClient() *http.Client {
	if s.Chat.client != nil {
		return s.Chat.client
	}
	return gitHTTP
}

// mx calls the Client-Server API (path under /_matrix/client/v3) as the bot and decodes a 2xx answer into out. A 429
// is waited out once when the homeserver asks for 10 s or less. code is the HTTP status (0: no answer); class is "" on
// a 2xx, else the contract's class, with the homeserver's words (token hidden).
func (s *Service) mx(ctx context.Context, cl *http.Client, method, path string, in, out any) (code int, class, msg string) {
	var b []byte
	if in != nil {
		b, _ = json.Marshal(in)
	}
	for try := 0; ; try++ {
		req, err := http.NewRequestWithContext(ctx, method, s.Chat.URL+"/_matrix/client/v3"+path, bytes.NewReader(b))
		if err != nil {
			return 0, "chat_error", s.chatMsg(err.Error())
		}
		req.Header.Set("Authorization", "Bearer "+s.Chat.AlertToken)
		req.Header.Set("User-Agent", "berite")
		if in != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := cl.Do(req)
		if err != nil {
			class, msg = chatErr(err)
			return 0, class, s.chatMsg(msg)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()
		if resp.StatusCode/100 == 2 {
			if err == nil && out != nil {
				err = json.Unmarshal(body, out)
			}
			if err != nil {
				return resp.StatusCode, "chat_error", s.chatMsg("the homeserver's answer can't be read: " + err.Error())
			}
			return resp.StatusCode, "", ""
		}
		var e struct {
			Errcode, Error string
			RetryAfterMS   int64 `json:"retry_after_ms"`
		}
		json.Unmarshal(body, &e)
		if wait := time.Duration(e.RetryAfterMS) * time.Millisecond; resp.StatusCode == http.StatusTooManyRequests && try == 0 && wait <= 10*time.Second {
			select {
			case <-ctx.Done():
			case <-time.After(wait):
				continue
			}
		}
		class = map[int]string{400: "chat_rejected", 401: "chat_auth", 403: "chat_not_joined", 404: "chat_rejected"}[resp.StatusCode]
		if class == "" {
			class = "chat_error" // 429 after the wait, 5xx
		}
		if msg = strings.TrimPrefix(e.Errcode+": "+e.Error, ": "); msg == ": " || msg == "" {
			msg = resp.Status
		}
		return resp.StatusCode, class, s.chatMsg(msg)
	}
}

// matrixRoom joins room (taking an invite; a room the bot may not join is chat_not_joined) and refuses it when it is
// encrypted (chat_encrypted): Berite has no keys, and people there believe what they read is end-to-end encrypted.
func (s *Service) matrixRoom(ctx context.Context, cl *http.Client, room string) (string, string) {
	if _, class, msg := s.mx(ctx, cl, http.MethodPost, "/join/"+url.PathEscape(room), map[string]any{}, nil); class != "" {
		return class, msg
	}
	switch code, class, msg := s.mx(ctx, cl, http.MethodGet, "/rooms/"+url.PathEscape(room)+"/state/m.room.encryption/", nil, nil); code {
	case http.StatusOK:
		return "chat_encrypted", "" // the message is the homeserver's words; the app has its own text for this class
	case http.StatusNotFound: // no encryption state event
		return "", ""
	default:
		return class, msg
	}
}

// matrixSend posts md in room as the bot's m.notice (no one is notified) with transaction id txn (the same txn posts
// once): matrixHTML's HTML, a body with no scanned text, no mentions, and a reply to event replyTo when set.
func (s *Service) matrixSend(ctx context.Context, cl *http.Client, room, txn, md, replyTo string) (string, string) {
	content := map[string]any{"msgtype": "m.notice", "body": matrixBody(md), "format": "org.matrix.custom.html",
		"formatted_body": matrixHTML(md, s.PublicURL), "m.mentions": map[string]any{}}
	if replyTo != "" {
		content["m.relates_to"] = map[string]any{"m.in_reply_to": map[string]string{"event_id": replyTo}}
	}
	_, class, msg := s.mx(ctx, cl, http.MethodPut, "/rooms/"+url.PathEscape(room)+"/send/m.room.message/"+url.PathEscape(txn), content, nil)
	return class, msg
}

// matrixAlert posts scan scanID's alert md in the alert room, unless the room is encrypted or the bot can't join it.
func (s *Service) matrixAlert(ctx context.Context, scanID int64, md string) (string, string) {
	cl := s.chatClient()
	if class, msg := s.matrixRoom(ctx, cl, s.Chat.AlertChannel); class != "" {
		return class, msg
	}
	return s.matrixSend(ctx, cl, s.Chat.AlertChannel, "berite-alert-"+strconv.FormatInt(scanID, 10), md, "")
}

// mxTxn is a transaction id for what Berite posts about key (an event or room id): the same key posts once a day.
func mxTxn(prefix, key string) string {
	sum := sha256.Sum256([]byte(key))
	return prefix + hex.EncodeToString(sum[:])[:32]
}

var (
	mxLink = regexp.MustCompile(`\[([^\]` + "`" + `]+)\]\(([^)\s` + "`" + `]+)\)`)
	mxCode = regexp.MustCompile("`[^`]*(`|$)")
)

// matrixHTML is v1's chat Markdown (code spans, **bold**, one |-table, Berite's own [text](url), lines) as Matrix
// HTML: each code span (every scanned value is one, see mdText) escaped inside <code>, a link only to public (the
// app's BERITE_PUBLIC_URL), everything else escaped text. Fixed tags only.
func matrixHTML(md, public string) string {
	var b strings.Builder
	table := false
	for i, line := range strings.Split(strings.TrimRight(md, "\n"), "\n") {
		if strings.HasPrefix(line, "|") {
			cells, dashes := mdCells(line)
			if dashes { // the |---|---| row
				continue
			}
			tag := "td"
			if !table {
				b.WriteString("<table>")
				tag, table = "th", true
			}
			b.WriteString("<tr>")
			for _, c := range cells {
				b.WriteString("<" + tag + ">" + mxInline(strings.TrimSpace(c), public) + "</" + tag + ">")
			}
			b.WriteString("</tr>")
			continue
		}
		if table {
			b.WriteString("</table>")
			table = false
		} else if i > 0 {
			b.WriteString("<br>")
		}
		b.WriteString(mxInline(line, public))
	}
	if table {
		b.WriteString("</table>")
	}
	return b.String()
}

// mdCells are a table row's cells (split on the | outside code spans), and whether all of them are dashes.
func mdCells(line string) ([]string, bool) {
	var cells []string
	code, start := false, 0
	for i := 0; i < len(line); i++ {
		if line[i] == '`' {
			code = !code
		} else if line[i] == '|' && !code {
			cells, start = append(cells, line[start:i]), i+1
		}
	}
	if cells = append(cells, line[start:])[1:]; len(cells) > 1 { // the text before the first | and after the last
		cells = cells[:len(cells)-1]
	}
	dashes := true
	for _, c := range cells {
		dashes = dashes && strings.Trim(strings.TrimSpace(c), "-") == "" && strings.TrimSpace(c) != ""
	}
	return cells, dashes
}

// mxInline is one line: code spans as <code> (mdText's \| back to |), the rest mxText.
func mxInline(s, public string) string {
	var b strings.Builder
	for {
		i := strings.IndexByte(s, '`')
		j := -1
		if i >= 0 {
			j = strings.IndexByte(s[i+1:], '`')
		}
		if j < 0 {
			return b.String() + mxText(s, public)
		}
		b.WriteString(mxText(s[:i], public) + "<code>" + html.EscapeString(strings.ReplaceAll(s[i+1:i+1+j], `\|`, "|")) + "</code>")
		s = s[i+2+j:]
	}
}

// mxText is Berite's own words: escaped, **bold**, and a [text](url) link only when url is under public.
func mxText(s, public string) string {
	var b strings.Builder
	last := 0
	for _, m := range mxLink.FindAllStringSubmatchIndex(s, -1) {
		b.WriteString(mxBold(s[last:m[0]]))
		if u := s[m[4]:m[5]]; public != "" && strings.HasPrefix(u, public+"/") {
			b.WriteString(`<a href="` + html.EscapeString(u) + `">` + mxBold(s[m[2]:m[3]]) + "</a>")
		} else {
			b.WriteString(mxBold(s[m[0]:m[1]]))
		}
		last = m[1]
	}
	return b.String() + mxBold(s[last:])
}

// mxBold escapes s and turns each pair of ** into <b></b> (an unpaired one is closed at the end).
func mxBold(s string) string {
	parts := strings.Split(html.EscapeString(s), "**")
	var b strings.Builder
	for i, p := range parts {
		if i > 0 {
			b.WriteString(map[bool]string{true: "<b>", false: "</b>"}[i%2 == 1])
		}
		b.WriteString(p)
	}
	if len(parts)%2 == 0 {
		b.WriteString("</b>")
	}
	return b.String()
}

// matrixBody is md for push, bridges and clients without HTML: each code span (every scanned value) is […] and the
// table goes, so only Berite's words, numbers and link are left.
func matrixBody(md string) string {
	var out []string
	for _, line := range strings.Split(strings.TrimRight(md, "\n"), "\n") {
		if strings.HasPrefix(line, "|") || (line == "" && len(out) > 0 && out[len(out)-1] == "") {
			continue
		}
		out = append(out, mxCode.ReplaceAllString(line, "[…]"))
	}
	return strings.Join(out, "\n")
}

// mxMax is the most elements Berite builds of one /sync event list or room map: the filter's 20 events a room is only
// a request, and a 3-byte {} becomes a 104-byte mxEvent in the 64 MiB worker.
// shortcut: 100 rooms with news in one sync at most; raise it if an install lists more rooms.
const mxMax = 100

var errMxMax = errors.New("a /sync event list or room map over " + strconv.Itoa(mxMax) + " items")

// mxList and mxMap are a homeserver's array and object, refused past mxMax elements before they are built.
type (
	mxList[T any] []T
	mxMap[T any]  map[string]T
)

func (l *mxList[T]) UnmarshalJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	return jsonstream.Array(dec, func() error {
		if len(*l) == mxMax {
			return errMxMax
		}
		var v T
		err := dec.Decode(&v)
		*l = append(*l, v)
		return err
	})
}

func (m *mxMap[T]) UnmarshalJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	*m = mxMap[T]{}
	return jsonstream.Object(dec, func(k string) error {
		if len(*m) == mxMax {
			return errMxMax
		}
		var v T
		err := dec.Decode(&v)
		(*m)[k] = v
		return err
	})
}

// mxEvent is the part of a room event Berite reads.
type mxEvent struct {
	Type, Sender string
	EventID      string `json:"event_id"`
	Content      struct {
		Msgtype, Body string
		RelatesTo     struct {
			RelType string `json:"rel_type"`
		} `json:"m.relates_to"`
	}
	Unsigned struct {
		Age *int64
	}
}

// mxGate is what a listed room's event is to Berite: "encrypted" (the room turned encryption on: only its admins can),
// "command" and the text after !berite, "old" (a command over 60 s old by the homeserver's own clock, or of
// unknown age: typed while Berite wasn't listening, so a restart never replays it), or "" (the bot's own events,
// users of other servers, notices, edits, an encrypted message in an unencrypted room, anything else).
func mxGate(ev mxEvent, bot string) (string, string) {
	_, server, _ := strings.Cut(bot, ":")
	_, from, _ := strings.Cut(ev.Sender, ":")
	switch {
	case ev.Type == "m.room.encryption":
		return "encrypted", ""
	case ev.Sender == bot || from != server || ev.Type != "m.room.message" || ev.Content.Msgtype != "m.text" || ev.Content.RelatesTo.RelType == "m.replace":
		return "", ""
	}
	body := ev.Content.Body
	n := min(len(body), len("!berite"))
	if rest := body[n:]; !strings.EqualFold(body[:n], "!berite") || (rest != "" && strings.TrimLeft(rest, " \t\n") == rest) {
		return "", ""
	}
	if ev.Unsigned.Age == nil || *ev.Unsigned.Age > 60000 {
		return "old", ""
	}
	return "command", strings.TrimSpace(body[n:])
}

// mxSync is the sync loop's view of the listed rooms.
type mxSync struct {
	s     *Service
	cl    *http.Client
	bot   string
	rooms map[string]bool // listed rooms it reads: joined and not encrypted
	told  map[string]bool // encrypted rooms already told so in this run
	issue [2]string       // a listed room's problem (class, words), shown while the loop works
	setup time.Time
}

// RunMatrixSync is the worker's command loop on Matrix (BERITE_CHAT=matrix with the token and BERITE_CHAT_CHANNELS;
// else it returns at once): it long-polls /sync for the listed rooms and answers each command in its room. After an
// error it waits 5 s, doubling to 5 min; the error is in chat_state for GET /v1/chat until a sync answers again.
// shortcut: one worker (compose and the chart run one); claim each event id in hook_delivery first if it ever scales.
func (s *Service) RunMatrixSync(ctx context.Context) {
	if s.Chat.Server != "matrix" || s.Chat.AlertToken == "" || len(s.Chat.Channels) == 0 {
		return
	}
	cl := *s.chatClient()
	cl.Timeout = 2 * matrixPoll // v1's 20 s would cut every idle poll
	m := &mxSync{s: s, cl: &cl, told: map[string]bool{}}
	var wait time.Duration
	for ctx.Err() == nil {
		synced, class, msg := m.listen(ctx)
		switch {
		case ctx.Err() != nil:
			return
		case class == "": // a listed room had a problem: join and check the rooms again
			continue
		case synced:
			wait = 0
		}
		wait = min(max(2*wait, matrixBackoff), 60*matrixBackoff)
		if class == "chat_auth" || class == "chat_rejected" { // a person must act: a new token, the settings
			wait = 60 * matrixBackoff
		}
		slog.Warn("matrix sync failed", "error", class, "message", msg, "retry_in", wait)
		if _, err := s.Pool.Exec(ctx, `UPDATE chat_state SET sync_error = $1, sync_message = $2, updated_at = now() WHERE id = 1`, class, msg); err != nil && ctx.Err() == nil {
			slog.Error("matrix sync state", "err", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
}

// listen checks the bot and its rooms, then syncs until an error (its class and words; synced: a sync answered),
// or, with class "", until a room problem is 5 min old.
func (m *mxSync) listen(ctx context.Context) (synced bool, class, msg string) {
	s := m.s
	var who struct {
		UserID string `json:"user_id"`
	}
	if _, class, msg := s.mx(ctx, m.cl, http.MethodGet, "/account/whoami", nil, &who); class != "" {
		return false, class, msg
	}
	_, server, _ := strings.Cut(who.UserID, ":")
	for _, u := range s.Chat.Users {
		if _, us, _ := strings.Cut(u, ":"); us != server {
			return false, "chat_rejected", s.chatMsg("BERITE_CHAT_USERS: " + u + " isn't on the bot's server " + server +
				": Berite takes commands from that server's users only, whose sender it can trust")
		}
	}
	m.bot, m.rooms, m.issue, m.setup = who.UserID, map[string]bool{}, [2]string{}, time.Now()
	for _, r := range s.Chat.Channels {
		switch class, msg := s.matrixRoom(ctx, m.cl, r); class {
		case "":
			m.rooms[r] = true
		case "chat_encrypted":
			m.encrypted(ctx, r)
		case "chat_not_joined", "chat_rejected":
			m.issue = [2]string{"chat_not_joined", msg}
			slog.Warn("matrix: Berite can't join a listed room: invite it", "room", r, "message", msg)
		default:
			return false, class, msg
		}
	}
	var since string
	s.Pool.QueryRow(ctx, `SELECT coalesce(sync_since, '') FROM chat_state WHERE id = 1`).Scan(&since)
	b, _ := json.Marshal(map[string]any{"presence": map[string]any{"not_types": []string{"*"}}, "account_data": map[string]any{"not_types": []string{"*"}},
		"room": map[string]any{"rooms": s.Chat.Channels, "timeline": map[string]any{"types": []string{"m.room.message", "m.room.encrypted", "m.room.encryption"}, "limit": 20},
			"state": map[string]any{"types": []string{"m.room.encryption"}}, "ephemeral": map[string]any{"not_types": []string{"*"}},
			"account_data": map[string]any{"not_types": []string{"*"}}}})
	for ctx.Err() == nil {
		if m.issue[0] != "" && time.Since(m.setup) > 60*matrixBackoff {
			return synced, "", ""
		}
		q := url.Values{"filter": {string(b)}, "timeout": {"0"}}
		if since != "" {
			q.Set("since", since)
			q.Set("timeout", strconv.FormatInt(matrixPoll.Milliseconds(), 10))
		}
		var r struct {
			NextBatch string `json:"next_batch"`
			Rooms     struct {
				Join mxMap[struct {
					State, Timeline struct{ Events mxList[mxEvent] }
				}]
				Leave mxMap[json.RawMessage]
			}
		}
		code, class, msg := s.mx(ctx, m.cl, http.MethodGet, "/sync?"+q.Encode(), nil, &r)
		if code == http.StatusBadRequest && since != "" { // the homeserver forgot the token: start over, run nothing
			slog.Warn("matrix sync: the homeserver refused the stored position; starting from now", "message", msg)
			since = ""
			continue
		}
		if class != "" {
			return synced, class, msg
		}
		if len(r.NextBatch) > 1024 { // it is stored and sent with every later sync
			return synced, "chat_error", "the homeserver's sync position is over 1 KiB"
		}
		if since != "" { // the first sync is history: it runs nothing
			for room, j := range r.Rooms.Join {
				for _, ev := range append(j.State.Events, j.Timeline.Events...) {
					if m.rooms[room] {
						m.event(ctx, room, ev)
					}
				}
			}
			for room := range r.Rooms.Leave {
				if m.rooms[room] {
					delete(m.rooms, room)
					m.issue = [2]string{"chat_not_joined", ""}
					slog.Warn("matrix: Berite is no longer in a listed room: invite it again", "room", room)
				}
			}
		}
		since, synced = r.NextBatch, true
		if _, err := s.Pool.Exec(ctx, `UPDATE chat_state SET sync_since = $1, sync_at = now(), sync_error = NULLIF($2, ''),
			sync_message = NULLIF($3, ''), updated_at = now() WHERE id = 1`, since, m.issue[0], m.issue[1]); err != nil && ctx.Err() == nil {
			return synced, "chat_error", s.chatMsg("storing the sync position: " + err.Error())
		}
	}
	return synced, "chat_error", "stopped"
}

// event handles one event of a listed room: a command gets v1's answer as a reply (the event id makes a re-handled
// event reply once and a replayed scan answer with its first scan).
func (m *mxSync) event(ctx context.Context, room string, ev mxEvent) {
	switch what, text := mxGate(ev, m.bot); what {
	case "encrypted":
		m.encrypted(ctx, room)
	case "old":
		slog.Info("matrix command skipped: older than 60 s, typed while Berite wasn't listening", "room", room, "event", ev.EventID)
	case "command":
		reply, _ := m.s.chatCommand(ctx, "matrix", ev.Sender, room, false, ev.EventID, []byte(ev.EventID), text)
		if class, msg := m.s.matrixSend(ctx, m.cl, room, mxTxn("berite-reply-", ev.EventID), reply, ev.EventID); class != "" {
			slog.Warn("matrix reply not sent", "room", room, "event", ev.EventID, "error", class, "message", msg)
		}
	}
}

// encrypted stops reading room and says so there, once per room in this run (and once a day: the txn).
func (m *mxSync) encrypted(ctx context.Context, room string) {
	delete(m.rooms, room)
	m.issue = [2]string{"chat_encrypted", ""}
	slog.Warn("matrix: a listed room is encrypted, Berite reads nothing there", "room", room)
	if m.told[room] {
		return
	}
	m.told[room] = true
	if class, msg := m.s.matrixSend(ctx, m.cl, room, mxTxn("berite-encrypted-", room),
		"This room is encrypted, so Berite can't read commands here. Use an unencrypted room.", ""); class != "" {
		slog.Warn("matrix reply not sent", "room", room, "error", class, "message", msg)
	}
}
