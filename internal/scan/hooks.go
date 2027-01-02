package scan

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/berite-dev/berite/internal/auth"
	"github.com/berite-dev/berite/internal/connect"
	"github.com/berite-dev/berite/internal/web"
)

// maxHook caps a webhook body; GitHub, GitLab and Gitea push/PR payloads are far smaller. shortcut: a push of
// thousands of files can exceed it (413, no scan); raise it if that happens.
const maxHook = 1 << 20

// hookSlots is how many unauthenticated signed-hook bodies (GitHub, Gitea) are read at once; hookReadTimeout bounds
// each read (a var for the test). GitLab checks its token before the body, so it needs neither.
var (
	hookSlots       = make(chan struct{}, 4)
	hookReadTimeout = 5 * time.Second
)

var providerNames = map[string]string{"github": "GitHub", "gitlab": "GitLab", "gitea": "Gitea"}

// sender is the server that a webhook's address and secret speak for. It can only touch that one's repositories.
type sender struct {
	kind string // github | gitlab | gitea
	name string // for the log
	conn int64  // the connection's number in /v1/hooks/c/{id}; 0 = an old address, one per kind, with its secret in .env
}

func oldSender(kind string) sender { return sender{kind: kind, name: providerNames[kind]} }

// asHook is r of a webhook that proved its secret: from here on it acts as a Member.
func asHook(r *http.Request, from sender) *http.Request {
	return r.WithContext(auth.With(r.Context(), auth.Person{Name: "webhook " + from.name, Role: "member", Via: "webhook"}))
}

// ConnectionHook handles POST /v1/hooks/c/{id}, the webhook address of one connection: as GitHubHook, GitLabHook or
// GiteaHook, whichever the connection is. 404 without a connection or a secret (connect's NewHook).
func (s *Service) ConnectionHook(w http.ResponseWriter, r *http.Request) {
	var from sender
	var hash []byte
	var secret *string
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		err = pgx.ErrNoRows
	} else {
		err = s.Pool.QueryRow(r.Context(), `SELECT c.id, c.kind, c.name, h.hash, h.secret FROM connection_hook h JOIN connection c ON c.id = h.connection_id WHERE c.id = $1`, id).
			Scan(&from.conn, &from.kind, &from.name, &hash, &secret)
	}
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	case err != nil:
		slog.Error("webhook", "connection", id, "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
	case from.kind == "gitlab":
		s.tokenHook(w, r, from, hash)
	default:
		s.signedHook(w, r, from, deref(secret))
	}
}

// GitHubHook handles POST /v1/hooks/github. 404 while BERITE_GITHUB_WEBHOOK_SECRET is unset; 401 unless
// X-Hub-Signature-256 is the HMAC-SHA256 of this exact body (constant-time compare). push to the default branch →
// a scan of HEAD; pull_request opened/synchronize/reopened, or edited with changes.base (a retarget)
// → a scan of the head sha that posts feedback; closed (also merged) → its open findings fixed, once per delivery.
// Anything else, and events for repos that are not registered, → 204. A scan → 202 {"id"}; the scan runs async.
func (s *Service) GitHubHook(w http.ResponseWriter, r *http.Request) {
	s.signedHook(w, r, oldSender("github"), s.GitHubSecret)
}

// GiteaHook handles POST /v1/hooks/gitea like GitHubHook (Gitea's payloads are GitHub's shape): X-Gitea-Signature is
// the bare hex HMAC-SHA256 of the body with BERITE_GITEA_WEBHOOK_SECRET, the event is in X-Gitea-Event. A new commit
// on a PR is action synchronized, a retarget edited with changes.ref. Forgejo (a Gitea fork) uses this route too: it
// sends the same payloads and X-Gitea-* copies of its own X-Forgejo-* headers, which are read when those are missing.
func (s *Service) GiteaHook(w http.ResponseWriter, r *http.Request) {
	s.signedHook(w, r, oldSender("gitea"), s.GiteaSecret)
}

// repoSQL (a hookRepo's args) is the registered repository that an event is about: on the server that sent it, and with
// that connection. Another connection's repository there has a login that this sender knows nothing of.
const repoSQL = `SELECT id, url FROM repo WHERE lower(url) = ANY($1) AND provider = $2 AND connection_id IS NOT DISTINCT FROM $3`

// hookRepo returns repoSQL's args for an event about repo (its address, or for Gitea its full name); nil = it isn't on the
// server that sent it. An old address speaks for the server in .env, or for the connection that was saved from it, whose
// lines may be gone by now, as long as that has the same address.
func (s *Service) hookRepo(ctx context.Context, from sender, repo string) ([]any, error) {
	id, address := from.conn, ""
	if id == 0 {
		var err error
		if id, address, err = connect.TakenOver(ctx, s.Pool, from.kind); err != nil {
			return nil, err
		}
	}
	hosts, conn := s.envHosts(map[string]bool{from.kind: id == 0}), (*int64)(nil)
	if id != 0 {
		conn = &id
		all, err := connect.Shown(ctx, s.Pool)
		if err != nil {
			return nil, err
		}
		for _, c := range all {
			if c.ID == id && (address == "" || address == c.Settings["address"]) {
				hosts = append(hosts, savedHost(c))
			}
		}
	}
	if from.kind == "gitea" && len(hosts) > 0 {
		repo = hosts[0].Web + "/" + repo
	}
	h, canon, err := parseRepo(hosts, repo)
	if err != nil {
		return nil, nil // not a repository that Berite could have registered
	}
	return []any{spellings(h, canon), from.kind, conn}, nil
}

// signedHook is a webhook whose body is signed with HMAC-SHA256 (GitHub, Gitea, Forgejo).
func (s *Service) signedHook(w http.ResponseWriter, r *http.Request, from sender, secret string) {
	sigHeader, sigPrefix, eventHeader := "X-Hub-Signature-256", "sha256=", "X-GitHub-Event"
	if from.kind == "gitea" {
		sigHeader, sigPrefix, eventHeader = "X-Gitea-Signature", "", "X-Gitea-Event"
		if r.Header.Get(sigHeader) == "" {
			sigHeader = "X-Forgejo-Signature"
		}
		if r.Header.Get(eventHeader) == "" {
			eventHeader = "X-Forgejo-Event"
		}
	}
	if secret == "" {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	body, ok := slotBody(w, r)
	if !ok {
		return
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write(body)
	if !hmac.Equal([]byte(r.Header.Get(sigHeader)), []byte(sigPrefix+hex.EncodeToString(m.Sum(nil)))) {
		web.JSON(w, http.StatusUnauthorized, map[string]string{"error": "bad signature"})
		return
	}
	r = asHook(r, from)
	var ev struct {
		Ref, After, Action string
		Deleted            bool
		Number             int
		Changes            struct{ Base, Ref json.RawMessage } // set on an edited PR whose target branch changed (GitHub: base, Gitea: ref)
		PullRequest        struct {
			Head struct{ SHA string }
			Base struct{ Ref string } // the target branch
		} `json:"pull_request"`
		Repository struct {
			HTMLURL       string `json:"html_url"`
			FullName      string `json:"full_name"`
			DefaultBranch string `json:"default_branch"`
		}
	}
	if err := json.Unmarshal(body, &ev); err != nil {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	repo := ev.Repository.HTMLURL
	// Gitea builds html_url from the host the request that caused the event came in on (a PR opened through its API
	// on an IP has http://<ip>/…), so a Gitea repo is its full_name on its server; hookRepo checks it.
	if from.kind == "gitea" {
		repo = ev.Repository.FullName
	}
	// Each provider sends only its own words (GitHub synchronize/changes.base, Gitea synchronized/changes.ref), so
	// accepting both from either changes nothing; a deleted branch has no `deleted` on Gitea, only a zero sha.
	switch r.Header.Get(eventHeader) {
	case "push":
		if deleted := ev.Deleted || ev.After != "" && strings.Trim(ev.After, "0") == ""; !deleted && ev.Ref == "refs/heads/"+ev.Repository.DefaultBranch {
			s.hookScan(w, r, body, from, repo, ev.After, nil, "", false)
			return
		}
	case "pull_request":
		if ev.Action == "closed" {
			s.hookClose(w, r, body, from, repo, ev.Number)
			return
		}
		// edited with a new target branch = the PR was retargeted: rescan against the new target's file
		retarget := ev.Action == "edited" && (set(ev.Changes.Base) || set(ev.Changes.Ref))
		if a := ev.Action; a == "opened" || a == "synchronize" || a == "synchronized" || a == "reopened" || retarget {
			s.hookScan(w, r, body, from, repo, ev.PullRequest.Head.SHA, &ev.Number, ev.PullRequest.Base.Ref, retarget)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent) // ping, other events and actions, other branches
}

// set: a JSON field that is there and not null.
func set(v json.RawMessage) bool { return len(v) > 0 && string(v) != "null" }

// GitLabHook handles POST /v1/hooks/gitlab like GitHubHook, authenticated by X-Gitlab-Token =
// BERITE_GITLAB_WEBHOOK_SECRET (constant-time; GitLab signs nothing, so the token is the only check). Push Hook to the
// default branch → HEAD; Merge Request Hook open/reopen, or update with new commits (oldrev) or a new
// target branch (changes.target_branch) → the last commit, with feedback on the MR; close or merge → its open
// findings fixed.
func (s *Service) GitLabHook(w http.ResponseWriter, r *http.Request) {
	if s.GitLabSecret == "" {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	hash := sha256.Sum256([]byte(s.GitLabSecret))
	s.tokenHook(w, r, oldSender("gitlab"), hash[:])
}

// tokenHook is a webhook that sends its secret along (GitLab); hash is the secret's SHA-256.
func (s *Service) tokenHook(w http.ResponseWriter, r *http.Request, from sender, hash []byte) {
	if sum := sha256.Sum256([]byte(r.Header.Get("X-Gitlab-Token"))); subtle.ConstantTimeCompare(sum[:], hash) != 1 {
		web.JSON(w, http.StatusUnauthorized, map[string]string{"error": "bad token"})
		return
	}
	r = asHook(r, from)
	body, ok := hookBody(w, r)
	if !ok {
		return
	}
	var ev struct {
		Ref         string
		CheckoutSHA string `json:"checkout_sha"`
		Project     struct {
			WebURL        string `json:"web_url"`
			DefaultBranch string `json:"default_branch"`
		}
		Attrs struct {
			IID          int
			Action       string
			OldRev       string
			TargetBranch string              `json:"target_branch"`
			LastCommit   struct{ ID string } `json:"last_commit"`
		} `json:"object_attributes"`
		Changes struct {
			TargetBranch json.RawMessage `json:"target_branch"` // set on an update that retargeted the MR
		}
	}
	if err := json.Unmarshal(body, &ev); err != nil {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	switch r.Header.Get("X-Gitlab-Event") {
	case "Push Hook":
		if ev.CheckoutSHA != "" && ev.Ref == "refs/heads/"+ev.Project.DefaultBranch {
			s.hookScan(w, r, body, from, ev.Project.WebURL, ev.CheckoutSHA, nil, "", false)
			return
		}
	case "Merge Request Hook":
		if a := ev.Attrs.Action; a == "close" || a == "merge" {
			s.hookClose(w, r, body, from, ev.Project.WebURL, ev.Attrs.IID)
			return
		}
		// update with changes.target_branch = the MR was retargeted: rescan against the new target's file
		retarget := ev.Attrs.Action == "update" && ev.Changes.TargetBranch != nil
		if a := ev.Attrs.Action; a == "open" || a == "reopen" || a == "update" && ev.Attrs.OldRev != "" || retarget {
			s.hookScan(w, r, body, from, ev.Project.WebURL, ev.Attrs.LastCommit.ID, &ev.Attrs.IID, ev.Attrs.TargetBranch, retarget)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// slotBody is hookBody for a body read before its sender can be checked (a signature or token inside it), so anyone
// can send one: a few at a time, each with a short deadline, keeps a flood of slow forged bodies from filling memory.
// A delivery waits for a slot as long as one read may take (blocked senders get the channel in arrival order), so a
// few stalled bodies can't refuse it. false = the reply (429/413/400) is written.
func slotBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	wait := time.NewTimer(hookReadTimeout)
	defer wait.Stop()
	select {
	case hookSlots <- struct{}{}:
	case <-r.Context().Done():
		return nil, false
	case <-wait.C:
		w.Header().Set("Retry-After", "5")
		web.JSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many requests"})
		return nil, false
	}
	http.NewResponseController(w).SetReadDeadline(time.Now().Add(hookReadTimeout)) // unsupported writers (tests) keep the server's
	body, ok := hookBody(w, r)
	<-hookSlots
	return body, ok
}

// hookBody reads the capped body; false = the reply (413/400) is written.
func hookBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxHook))
	if err != nil {
		if mbe := (*http.MaxBytesError)(nil); errors.As(err, &mbe) {
			web.JSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "body over " + strconv.Itoa(maxHook) + " bytes"})
		} else {
			web.JSON(w, http.StatusBadRequest, map[string]string{"error": "unreadable body"})
		}
		return nil, false
	}
	return body, true
}

// hookClose handles a closed or merged PR/MR of a registered repo: its asset (<repo>#pr/<n>) is never scanned again,
// so its queued and running scans are canceled (as POST /v1/scans/{id}/cancel), and its open findings, and those
// ignored by .beriteignore or VEX (else kept forever), turn fixed in one statement; 204. Ignores set by hand stay. The
// delivery is remembered like hookScan's: a replay of it (same delivery id or body) within hookWindow answers 202
// duplicate and fixes nothing, so it can't fix a reopened PR/MR's findings again.
// shortcut: a scan already saving its results can't be canceled and saves its findings open again; fix them after
// it if that shows up.
func (s *Service) hookClose(w http.ResponseWriter, r *http.Request, body []byte, from sender, repo string, pr int) {
	which, err := s.hookRepo(r.Context(), from, repo)
	if err != nil {
		slog.Error("webhook", "provider", from.kind, "connection", from.conn, "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if which == nil || pr < 1 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	delivery, sum := hookKey(r, from.kind, body)
	var fixed, repoID int64
	var url string
	errSeen := errors.New("seen")
	err = auth.Change(r.Context(), s.Pool, func(tx pgx.Tx) (l auth.Line, err error) {
		// a repo Berite doesn't know: nothing, not even the delivery's row (ErrNoRows → 204)
		err = tx.QueryRow(r.Context(), repoSQL, which...).Scan(&repoID, &url)
		if err != nil {
			return l, err
		}
		if _, err := tx.Exec(r.Context(), `DELETE FROM hook_delivery WHERE received_at < now() - $1::interval`, hookWindow); err != nil {
			return l, err
		}
		// the unique keys make this the seen check too, also for two copies at once
		tag, err := tx.Exec(r.Context(), `INSERT INTO hook_delivery (provider, connection_id, delivery, body_sha256) VALUES ($1, $2, $3, $4)
			ON CONFLICT DO NOTHING`, from.kind, from.conn, delivery, sum[:])
		if err == nil && tag.RowsAffected() == 0 {
			return l, errSeen
		}
		var canceled int64
		if err == nil { // first, so a scan stopped here can't save its findings open after they turn fixed
			tag, err = tx.Exec(r.Context(), cancelScans+`repo_id = $1 AND pr = $2`, repoID, pr)
			canceled = tag.RowsAffected()
		}
		if err == nil {
			// the CASE keeps an open finding's MCP restore mark, which the ignored_note CHECK allows
			tag, err = tx.Exec(r.Context(), `UPDATE finding SET status = 'fixed', fixed_at = coalesce(fixed_at, now()),
				ignored_reason = NULL, ignored_at = NULL, ignored_note = CASE WHEN status = 'ignored' THEN NULL ELSE ignored_note END
				WHERE asset = $1 AND (status = 'open' OR ignored_reason IN ('ignore_file', 'vex'))`, url+"#pr/"+strconv.Itoa(pr))
			fixed = tag.RowsAffected()
		}
		if fixed+canceled > 0 {
			l = auth.Line{Action: "hook.close", Thing: url + "#pr/" + strconv.Itoa(pr), Detail: map[string]any{"fixed": fixed, "canceled": canceled}}
		}
		return l, err
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		w.WriteHeader(http.StatusNoContent)
		return
	case errors.Is(err, errSeen):
		slog.Info("webhook delivery already seen", "provider", from.kind, "connection", from.conn, "pr", pr)
		web.JSON(w, http.StatusAccepted, map[string]any{"status": "duplicate"})
		return
	case err != nil:
		slog.Error("webhook close", "provider", from.kind, "connection", from.conn, "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	slog.Info("webhook PR closed", "provider", from.kind, "connection", from.conn, "fixed", fixed)
	w.WriteHeader(http.StatusNoContent)
}

// prFindingBatch bounds each delete of DeleteOldPRFindings, so it never holds many row locks at once.
var prFindingBatch = 1000

// DeleteOldPRFindings deletes PR/MR findings fixed more than 90 days ago (their sources, AI answers and tracker sends
// cascade), in batches, for the worker's sweep: each PR/MR keeps its own copy of the repo's findings. Only rows whose
// last scan is a PR/MR scan of that very asset; open, ignored and every other asset's findings stay. A row a scan
// holds is skipped until the next sweep.
func (s *Service) DeleteOldPRFindings(ctx context.Context) (int64, error) {
	for n := int64(0); ; {
		tag, err := s.Pool.Exec(ctx, `WITH old AS (SELECT f.id FROM finding f JOIN scan s ON s.id = f.last_seen_scan_id
			WHERE f.status = 'fixed' AND f.fixed_at < now() - interval '90 days' AND s.pr IS NOT NULL AND f.asset = s.path || '#pr/' || s.pr
			LIMIT $1 FOR UPDATE OF f SKIP LOCKED)
			DELETE FROM finding WHERE id IN (SELECT id FROM old)`, prFindingBatch)
		if err != nil {
			return n, err
		}
		if n += tag.RowsAffected(); tag.RowsAffected() < int64(prFindingBatch) {
			return n, nil
		}
	}
}

// maxQueuedPRs and maxQueuedHooks cap the queued scans per repo that a webhook may add to, of PRs/MRs and of the rest:
// the worker is serial, so a flood of distinct events would starve every other scan. A PR/MR has at most one queued
// scan, and GitHub never sends a refused delivery again, so its cap leaves room for a dependency bot's batch.
// shortcut: fixed numbers; make them settings if a busy repo needs more.
const (
	maxQueuedPRs   = 20
	maxQueuedHooks = 5
)

func queueCap(pr *int) int {
	if pr != nil {
		return maxQueuedPRs
	}
	return maxQueuedHooks
}

// deliveryHeader names each provider's delivery id; hookWindow is how long a delivery is remembered.
var deliveryHeader = map[string]string{"github": "X-GitHub-Delivery", "gitlab": "X-Gitlab-Event-UUID", "gitea": "X-Gitea-Delivery"}

const hookWindow = "30 days"

// hookKey is what hook_delivery remembers a delivery by: its id (untrusted header, kept only in the column's bounds;
// nil = none) and the SHA-256 of its body.
func hookKey(r *http.Request, provider string, body []byte) (*string, [32]byte) {
	var delivery *string
	if d := r.Header.Get(deliveryHeader[provider]); d != "" && len(d) <= 200 {
		delivery = &d
	}
	return delivery, sha256.Sum256(body)
}

// hookScan enqueues a scan for the registered repo that hookRepo finds (204 if there is none) and answers 202: of the PR/MR's
// head sha, or of HEAD for a push to the default branch (main may move on before the worker gets there, and a sha
// left behind would be a stale <repo>@<sha> copy). A delivery seen in the last hookWindow (same delivery id or same
// body) answers 202 with the scan it got then, whatever that scan's state (replays after the scan finished). A
// queued or running scan of the same repo, sha and PR/MR, or a queued HEAD scan, answers 202 with its id
// (redeliveries, events that repeat a sha, pushes in a row); 429 when the repo has queueCap queued scans
// of the event's class already (PR/MR scans, or the rest). A PR/MR event cancels that PR/MR's queued and running
// scans of other commits, which are stale. base: a
// PR/MR's target branch ("" = the default branch), checked like a ref. retarget: the event changed that target, so a
// queued or running scan of the sha (against the old target's file) is not reused and a queued one is canceled.
func (s *Service) hookScan(w http.ResponseWriter, r *http.Request, body []byte, from sender, repo, sha string, pr *int, base string, retarget bool) {
	which, err := s.hookRepo(r.Context(), from, repo)
	if err != nil {
		slog.Error("webhook", "provider", from.kind, "connection", from.conn, "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if which == nil {
		w.WriteHeader(http.StatusNoContent) // not a repo Berite could have registered
		return
	}
	if !shaRe.MatchString(sha) || pr != nil && *pr < 1 || base != "" && !validRef(base) {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "event without a commit sha or PR/MR number, or a bad target branch"})
		return
	}
	ref := sha
	if pr == nil {
		ref = "HEAD"
	}
	delivery, sum := hookKey(r, from.kind, body)
	repoID, id, _, err := s.hookQueue(r.Context(), "hook.scan", from, delivery, sum, ref, pr, base, retarget, repoSQL, which...)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		w.WriteHeader(http.StatusNoContent)
		return
	case errors.Is(err, errHookSeen):
		slog.Info("webhook delivery already seen", "provider", from.kind, "connection", from.conn, "repo", repoID, "scan", id)
		web.JSON(w, http.StatusAccepted, map[string]any{"id": id, "status": "duplicate"})
		return
	case errors.Is(err, errHookFull):
		web.JSON(w, http.StatusTooManyRequests, map[string]string{"error": "this repo has " + strconv.Itoa(queueCap(pr)) + " queued scans; try again later"})
		return
	case err != nil:
		slog.Error("webhook scan", "provider", from.kind, "connection", from.conn, "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	slog.Info("webhook scan queued", "provider", from.kind, "connection", from.conn, "repo", repoID, "scan", id, "pr", pr != nil)
	web.JSON(w, http.StatusAccepted, map[string]any{"id": id, "status": "queued"})
}

var errHookFull, errHookSeen = errors.New("full"), errors.New("seen")

// hookQueue is hookScan's transaction, shared with chat commands: the repo lookup (id, url; pgx.ErrNoRows = none)
// with args, the delivery seen before (errHookSeen + the scan it got then), the PR/MR's stale scans canceled, a queued
// or running scan to reuse, or a new one at ref (errHookFull at queueCap). fresh: the scan is new. action is the log's, for
// a new scan or canceled ones.
func (s *Service) hookQueue(ctx context.Context, action string, from sender, delivery *string, sum [32]byte, ref string, pr *int, base string, retarget bool,
	lookup string, args ...any) (repoID, id int64, fresh bool, err error) {
	var queued int
	var url string
	err = auth.Change(ctx, s.Pool, func(tx pgx.Tx) (l auth.Line, err error) {
		err = tx.QueryRow(ctx, lookup, args...).Scan(&repoID, &url)
		if err == nil {
			// Concurrent deliveries for one repo take turns, so a replay always sees the scan it repeats. 39 = this lock's
			// key space; hashint8 never overflows.
			_, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(39, hashint8($1))`, repoID)
		}
		if err == nil {
			_, err = tx.Exec(ctx, `DELETE FROM hook_delivery WHERE received_at < now() - $1::interval`, hookWindow)
		}
		if err == nil {
			err = tx.QueryRow(ctx, `SELECT scan_id FROM hook_delivery WHERE provider = $1 AND connection_id = $2 AND (delivery = $3 OR body_sha256 = $4)
				AND scan_id IS NOT NULL ORDER BY received_at LIMIT 1`, from.kind, from.conn, delivery, sum[:]).Scan(&id) // NULL: a close's
			if err == nil {
				return l, errHookSeen
			}
			if errors.Is(err, pgx.ErrNoRows) {
				err = nil
			}
		}
		asset, canceled := url, int64(0)
		if err == nil && pr != nil {
			asset += "#pr/" + strconv.Itoa(*pr)
			// As POST /v1/scans/{id}/cancel: a running scan stops at its next progress write or failure, never retried.
			var tag pgconn.CommandTag
			tag, err = tx.Exec(ctx, cancelScans+`repo_id = $1 AND pr = $2 AND (ref <> $3 OR $4)`, repoID, *pr, ref, retarget)
			canceled = tag.RowsAffected()
		}
		if err == nil {
			// one cap per class, PR/MR scans apart from the rest (pushes, chat, API scans), so outside contributors'
			// PRs/MRs can't refuse the default branch's scans; a scan still stopping after a cancel is never reused
			err = tx.QueryRow(ctx, `SELECT coalesce(min(id) FILTER (WHERE ref = $2 AND pr IS NOT DISTINCT FROM $3 AND NOT $4
				AND cancel_requested_at IS NULL AND (pr IS NOT NULL OR status = 'queued')), 0), count(*) FILTER (WHERE status = 'queued' AND (pr IS NULL) = ($3::int IS NULL))
				FROM scan WHERE repo_id = $1 AND status IN ('queued', 'running')`, repoID, ref, pr, retarget).Scan(&id, &queued)
		}
		if err == nil && id == 0 {
			if queued >= queueCap(pr) {
				return l, errHookFull
			}
			fresh = true
			id, err = s.enqueue(ctx, tx, url, scanners, false, nil, &repoID, &ref, pr, nil, nil, base)
		}
		if err == nil { // another repo's delivery with the same id or body (can't happen with real providers): not recorded
			_, err = tx.Exec(ctx, `INSERT INTO hook_delivery (provider, connection_id, delivery, body_sha256, scan_id) VALUES ($1, $2, $3, $4, $5)
				ON CONFLICT DO NOTHING`, from.kind, from.conn, delivery, sum[:], id)
		}
		if fresh || canceled > 0 {
			l = s.startLine(asset, ref, id)
			l.Action = action
			if canceled > 0 {
				l.Detail["canceled"] = canceled
			}
		}
		return l, err
	})
	return repoID, id, fresh && err == nil, err
}
