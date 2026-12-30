package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/queue"
)

// mxEv is a timeline event as a homeserver sends it (age: unsigned.age in ms).
func mxEv(typ, id, sender, msgtype, body string, age int) map[string]any {
	return map[string]any{"type": typ, "event_id": id, "sender": sender, "content": map[string]any{"msgtype": msgtype, "body": body},
		"unsigned": map[string]any{"age": age}}
}

// mxBatch is a /sync answer: next and each room's timeline events.
func mxBatch(next string, rooms map[string][]map[string]any, leave ...string) string {
	join := map[string]any{}
	for r, evs := range rooms {
		join[r] = map[string]any{"timeline": map[string]any{"events": evs}}
	}
	left := map[string]any{}
	for _, r := range leave {
		left[r] = map[string]any{}
	}
	b, _ := json.Marshal(map[string]any{"next_batch": next, "rooms": map[string]any{"join": join, "leave": left}})
	return string(b)
}

// TestMatrixSync drives RunMatrixSync as berite_worker (the shipped grants) against a fake homeserver: the first sync
// runs nothing; a listed user's scan is queued and answered as a reply, once (the same event again gets the same
// scan, the same txn); another user is refused; old commands, other rooms, the bot's own events are skipped; an
// encrypted room is refused with one reply; a refused position starts over and runs nothing; a kick and a wrong
// token show in chat_state and GET /v1/chat; a remote user in BERITE_CHAT_USERS stops the loop. Also: finish queues no
// alert without an alert room, and an encrypted alert room isn't retried.
func TestMatrixSync(t *testing.T) {
	s, ctx, owner := gitDBService(t)
	chatCleanup(t, s)
	logs := captureLogs(t)
	oldPoll, oldBackoff := matrixPoll, matrixBackoff
	matrixPoll, matrixBackoff = 300*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { matrixPoll, matrixBackoff = oldPoll, oldBackoff })
	for _, name := range []string{"app", "lib"} {
		if code, b := req(s.CreateRepo, "POST", "/v1/repos", `{"url":"https://github.com/`+owner+`/`+name+`"}`, nil); code != 201 {
			t.Fatalf("register: %d %s", code, b)
		}
	}
	heads := func(name string) (n int) {
		s.Pool.QueryRow(ctx, `SELECT count(*) FROM scan WHERE path = $1 AND ref = 'HEAD'`, "https://github.com/"+owner+"/"+name).Scan(&n)
		return n
	}

	tok := mxFakeToken()
	f, srv := newFakeHS(t, tok)
	txns := func() []string { _, t := f.snap(); return t }
	ops, enc, other := "!ops:example.org", "!enc:example.org", "!other:example.org"
	f.on("GET /account/whoami", answer(200, `{"user_id":"@berite:example.org","device_id":"W"}`))
	f.on("POST /join/", answer(200, `{}`))
	f.on("GET /rooms/%21enc:example.org/state/m.room.encryption/", answer(200, `{"algorithm":"m.megolm.v1.aes-sha2"}`))
	f.on("PUT /rooms/", answer(200, `{"event_id":"$sent"}`))
	batches := make(chan string, 10)
	var mu sync.Mutex
	var sinces []string
	f.on("GET /sync", func(w http.ResponseWriter, r *http.Request) {
		since := r.URL.Query().Get("since")
		mu.Lock()
		sinces = append(sinces, since)
		mu.Unlock()
		switch since {
		case "":
			io.WriteString(w, mxBatch("s0", map[string][]map[string]any{ops: {mxEv("m.room.message", "$hist", "@alice:example.org", "m.text", "!berite scan "+owner+"/lib", 5)}}))
		case "bad":
			answer(400, `{"errcode":"M_UNKNOWN","error":"Invalid stream token"}`)(w, r)
		case "auth":
			answer(401, `{"errcode":"M_UNKNOWN_TOKEN","error":"Invalid access token passed: `+tok+`"}`)(w, r)
		default:
			select {
			case b := <-batches:
				io.WriteString(w, b)
			case <-r.Context().Done(): // a stopped loop's request must not take the next run's batch
			case <-time.After(100 * time.Millisecond):
				io.WriteString(w, `{"next_batch":"`+since+`"}`)
			}
		}
	})
	c, err := NewChat(envOf("BERITE_CHAT", "matrix", "BERITE_CHAT_URL", srv.URL, "BERITE_CHAT_ALERT_TOKEN", tok,
		"BERITE_CHAT_CHANNELS", ops+","+enc, "BERITE_CHAT_USERS", "@alice:example.org"))
	if err != nil {
		t.Fatal(err)
	}
	c.client = srv.Client()
	w := *s
	w.Pool, w.Chat, w.PublicURL = rolePool(t, ctx, "berite_worker"), c, "https://berite.example.org"
	if err := w.ReportChat(ctx); err != nil {
		t.Fatal(err)
	}
	ac := c
	ac.AlertToken = "" // the api: no token, the lists for counts
	api := *s
	api.Pool, api.Chat = rolePool(t, ctx, "berite_api"), ac
	info := func() map[string]any {
		_, b := req(api.ChatInfo, "GET", "/v1/chat", "", nil)
		var m map[string]any
		json.Unmarshal(b, &m)
		return m
	}
	if m := info(); m["alerts"].(map[string]any)["on"] != false || m["commands"].(map[string]any)["on"] != true || m["sync"].(map[string]any)["at"] != nil {
		t.Errorf("before the loop: %v", m)
	}
	run := func(svc *Service) func() {
		lctx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { svc.RunMatrixSync(lctx); close(done) }()
		return func() { cancel(); <-done }
	}
	sentTo := func(n int) []map[string]any {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			got, _ := f.snap()
			if len(got) >= n || time.Now().After(deadline) {
				if len(got) != n {
					t.Fatalf("%d messages sent, want %d: %v", len(got), n, got)
				}
				return got
			}
		}
	}
	state := func() (since, class, msg string, at *time.Time) {
		var sp, cp, mp *string
		s.Pool.QueryRow(ctx, `SELECT sync_since, sync_error, sync_message, sync_at FROM chat_state WHERE id = 1`).Scan(&sp, &cp, &mp, &at)
		return deref(sp), deref(cp), deref(mp), at
	}
	waitState := func(want string) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if _, class, _, _ := state(); class == want {
				return
			}
			if time.Now().After(deadline) {
				since, class, msg, _ := state()
				t.Fatalf("chat_state sync: %q %q %q, want %q", since, class, msg, want)
			}
		}
	}

	stop := run(&w)
	// setup: the encrypted listed room is told once, and the first sync ran nothing
	got := sentTo(1)
	if got[0]["room"] != "%21enc:example.org" || got[0]["body"] != "This room is encrypted, so Berite can't read commands here. Use an unencrypted room." ||
		txns()[0] != mxTxn("berite-encrypted-", enc) {
		t.Errorf("encrypted room's reply: %v %v", got[0], txns())
	}
	waitState("chat_encrypted")
	if heads("lib") != 0 {
		t.Error("the first sync ran a command")
	}
	// commands
	scan := mxEv("m.room.message", "$a1", "@alice:example.org", "m.text", "!berite scan "+owner+"/app", 131)
	batches <- mxBatch("s1", map[string][]map[string]any{
		ops: {scan, mxEv("m.room.message", "$m1", "@mallory:example.org", "m.text", "!berite scan "+owner+"/app", 90),
			mxEv("m.room.message", "$old", "@alice:example.org", "m.text", "!berite scan "+owner+"/lib", 60001),
			mxEv("m.room.message", "$own", "@berite:example.org", "m.text", "!berite scan "+owner+"/lib", 5),
			mxEv("m.room.message", "$n1", "@alice:example.org", "m.notice", "!berite scan "+owner+"/lib", 5)},
		other: {mxEv("m.room.message", "$o1", "@alice:example.org", "m.text", "!berite scan "+owner+"/lib", 5)}})
	got = sentTo(3)
	var scanID int64
	if _, err := fmt.Sscanf(got[1]["body"].(string), "Scan %d of […] queued.", &scanID); err != nil || heads("app") != 1 || heads("lib") != 0 {
		t.Fatalf("alice's scan: %v, %d app and %d lib HEAD scans", got[1], heads("app"), heads("lib"))
	}
	if rel := got[1]["m.relates_to"].(map[string]any)["m.in_reply_to"].(map[string]any)["event_id"]; rel != "$a1" || txns()[1] != mxTxn("berite-reply-", "$a1") ||
		got[1]["msgtype"] != "m.notice" || len(got[1]["m.mentions"].(map[string]any)) != 0 || got[1]["room"] != "%21ops:example.org" ||
		!strings.Contains(got[1]["formatted_body"].(string), "<code>https://github.com/"+owner+"/app</code>") {
		t.Errorf("reply to alice: %v %v", got[1], txns())
	}
	if got[2]["body"] != "Only the users in BERITE_CHAT_USERS may start scans." || got[2]["m.relates_to"].(map[string]any)["m.in_reply_to"].(map[string]any)["event_id"] != "$m1" {
		t.Errorf("reply to mallory: %v", got[2])
	}
	if !strings.Contains(logs.String(), "matrix command skipped: older than 60 s") {
		t.Error("no log line for the old command")
	}
	var logged int // the worker's user wrote it: commands from Matrix don't go through the api
	if s.Pool.QueryRow(ctx, `SELECT count(*) FROM audit WHERE who = 'chat' AND via = 'chat' AND action = 'scan.start' AND detail->'scan' = to_jsonb($1::bigint)`, scanID).Scan(&logged); logged != 1 {
		t.Errorf("alice's scan: %d lines in the log, want 1", logged)
	}
	// the same event again (a re-sent sync): the same scan, the same txn; mallory's status works
	chatLimit.users = map[string]*chatUse{}
	batches <- mxBatch("s2", map[string][]map[string]any{ops: {scan, mxEv("m.room.message", "$m2", "@mallory:example.org", "m.text", fmt.Sprintf("!berite status %d", scanID), 5)}})
	got = sentTo(5)
	if got[3]["body"] != fmt.Sprintf("Scan %d was queued for this command already.", scanID) || txns()[3] != txns()[1] || heads("app") != 1 ||
		!strings.HasPrefix(got[4]["body"].(string), fmt.Sprintf("**Scan %d** of […] at […]: queued\nOpen: critical 0", scanID)) {
		t.Errorf("replay and status: %v / %v, txns %v, %d HEAD scans", got[3], got[4], txns(), heads("app"))
	}
	// an event with a wrongly typed field is skipped: the events around it are answered and the next sync goes on
	// from this batch; a sync whose event list isn't a list is still an error, and its batch is not taken
	odd := mxEv("m.room.message", "$x1", "@mallory:example.org", "m.text", "!berite help", 5)
	odd["content"] = map[string]any{"msgtype": "m.text", "body": 5}
	batches <- mxBatch("s2b", map[string][]map[string]any{ops: {mxEv("m.room.message", "$h1", "@alice:example.org", "m.text", "!berite help", 5),
		odd, mxEv("m.room.message", "$h2", "@alice:example.org", "m.text", "!berite help", 5)}})
	got = sentTo(7)
	if r5, r6 := got[5]["m.relates_to"].(map[string]any)["m.in_reply_to"], got[6]["m.relates_to"].(map[string]any)["m.in_reply_to"]; r5.(map[string]any)["event_id"] != "$h1" ||
		r6.(map[string]any)["event_id"] != "$h2" {
		t.Errorf("around the odd event: %v / %v", got[5], got[6])
	}
	batches <- `{"next_batch":"s2c","rooms":{"join":{"` + ops + `":{"timeline":{"events":5}}}}}`
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(logs.String(), "the homeserver's answer can't be read"); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a sync whose event list is a number was read")
		}
	}
	// the room turns encryption on: one reply, then that room is dropped (an encrypted message alone changes nothing)
	batches <- mxBatch("s3", map[string][]map[string]any{ops: {{"type": "m.room.encrypted", "event_id": "$e0", "sender": "@carol:example.org",
		"content": map[string]any{"algorithm": "m.megolm.v1.aes-sha2", "ciphertext": "x"}, "unsigned": map[string]any{"age": 5}},
		{"type": "m.room.encryption", "event_id": "$e1", "sender": "@alice:example.org", "state_key": "",
			"content": map[string]any{"algorithm": "m.megolm.v1.aes-sha2"}, "unsigned": map[string]any{"age": 5}},
		mxEv("m.room.message", "$a3", "@alice:example.org", "m.text", "!berite help", 5)}})
	got = sentTo(8)
	mu.Lock()
	if i := slices.Index(sinces, "s2b"); i < 0 || slices.Contains(sinces, "s2c") {
		t.Errorf("syncs after the odd event and the broken answer: %v", sinces[max(i, 0):])
	}
	mu.Unlock()
	if got[7]["room"] != "%21ops:example.org" || !strings.HasPrefix(got[7]["body"].(string), "This room is encrypted") {
		t.Errorf("encrypted message: %v", got[7])
	}
	batches <- mxBatch("s4", map[string][]map[string]any{ops: {{"type": "m.room.encrypted", "event_id": "$e2", "sender": "@carol:example.org", "unsigned": map[string]any{"age": 5}}}})
	time.Sleep(300 * time.Millisecond)
	if since, class, _, at := state(); since == "" || class != "chat_encrypted" || at == nil || time.Since(*at) > 5*time.Second || f.count("PUT ") > 8 {
		t.Errorf("after the encrypted room: since %q, %q, at %v, %d sent", since, class, at, f.count("PUT "))
	}
	stop()

	// a refused position starts over and runs nothing; a kick is chat_not_joined; a wrong token is chat_auth
	s.Pool.Exec(ctx, `UPDATE chat_state SET sync_since = 'bad'`)
	f.on("GET /rooms/%21enc:example.org/state/m.room.encryption/", answer(404, `{"errcode":"M_NOT_FOUND"}`))
	n := f.count("PUT ")
	stop = run(&w)
	waitState("")
	batches <- mxBatch("s5", nil, ops)
	waitState("chat_not_joined")
	if f.count("PUT ") != n || heads("lib") != 0 || !strings.Contains(logs.String(), "the homeserver refused the stored position") {
		t.Errorf("after a refused position: %d new messages, %d lib scans", f.count("PUT ")-n, heads("lib"))
	}
	m := info()
	if sy := m["sync"].(map[string]any); sy["error"] != "chat_not_joined" || sy["at"] == nil || m["commands"].(map[string]any)["on"] != true {
		t.Errorf("GET /v1/chat: %v", m)
	}
	batches <- `{"next_batch":"auth"}`
	waitState("chat_auth")
	stop()
	if _, _, msg, _ := state(); strings.Contains(msg, tok) || !strings.Contains(msg, "M_UNKNOWN_TOKEN") {
		t.Errorf("auth message: %q", msg)
	}

	// a user of another server can't be trusted: the loop refuses to run
	remote := w
	remote.Chat.Users = []string{"@alice:example.org", "@eve:evil.example"}
	s.Pool.Exec(ctx, `UPDATE chat_state SET sync_since = NULL, sync_error = NULL`)
	syncs := len(sinces)
	stop = run(&remote)
	waitState("chat_rejected")
	stop()
	if _, _, msg, _ := state(); msg != "BERITE_CHAT_USERS: @eve:evil.example isn't on the bot's server example.org: Berite takes commands from that server's users only, whose sender it can trust" ||
		len(sinces) != syncs {
		t.Errorf("remote user: %q, %d syncs", msg, len(sinces)-syncs)
	}
	for _, l := range strings.Split(logs.String(), "\n") {
		if strings.Contains(l, tok) {
			t.Errorf("token in a log line: %s", l)
		}
	}

	// alerts: none queued without an alert room; an encrypted alert room fails chat_encrypted, not retried
	id := chatScan(t, ctx, s, s.Root+"/m", nil)
	chatFinding(t, ctx, s, id, id, 0, s.Root+"/m", "critical", "t", "f", 1, "")
	if err := w.finish(ctx, id, s.Root+"/m", 1, nil, nil); err != nil || alertJobs(t, ctx, s, id) != 0 {
		t.Errorf("no alert room: %v, %d alert jobs", err, alertJobs(t, ctx, s, id))
	}
	w.Chat.AlertChannel = enc
	f.on("GET /rooms/%21enc:example.org/state/m.room.encryption/", answer(200, `{"algorithm":"m.megolm.v1.aes-sha2"}`))
	n = f.count("PUT ")
	if err := w.RunChatAlert(ctx, []byte(fmt.Sprintf(`{"scan_id":%d}`, id))); !errors.Is(err, queue.ErrNoRetry) || f.count("PUT ") != n {
		t.Errorf("encrypted alert room: %v, %d sent", err, f.count("PUT ")-n)
	}
	var st, cl string
	if s.Pool.QueryRow(ctx, `SELECT last_status, last_error FROM chat_state WHERE id = 1`).Scan(&st, &cl); st != "failed" || cl != "chat_encrypted" {
		t.Errorf("chat_state after the encrypted alert room: %s %s", st, cl)
	}
}
