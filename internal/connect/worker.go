package connect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/berite-dev/berite/internal/auth"
)

// Keys are the keys in BERITE_CONNECTION_KEY, which only the worker has: the one that counts, and after a comma the old
// one while it is being changed. None: no login can be saved.
type Keys []Key

// NewKeys reads BERITE_CONNECTION_KEY.
func NewKeys(setting string) (Keys, error) {
	if strings.TrimSpace(setting) == "" {
		return nil, nil
	}
	parts := strings.Split(setting, ",")
	if len(parts) > 2 {
		return nil, errors.New("BERITE_CONNECTION_KEY: want one key, or the new one, a comma and the old one")
	}
	var k Keys
	for _, part := range parts {
		key, err := NewKey(strings.TrimSpace(part))
		if err != nil {
			return nil, err
		}
		if !slices.Contains(k.names(), key.Name()) {
			k = append(k, key)
		}
	}
	return k, nil
}

func (k Keys) names() []string {
	names := []string{} // not nil: that is NULL in SQL
	for _, key := range k {
		names = append(names, key.Name())
	}
	return names
}

// Start comes before the worker's first use of a saved connection. It fails if one is locked with a key that isn't here:
// a worker that went on would act like a new install. Else the api gets the public half, and what the old key locked is
// locked again with the new one.
func (k Keys) Start(ctx context.Context, pool *pgxpool.Pool) error {
	// connection_key: only the worker writes it, so no key name that somebody made up stops it
	rows, _ := pool.Query(ctx, `SELECT l.key_name FROM connection_login l JOIN connection c ON c.id = l.connection_id
		WHERE c.deleted_at IS NULL AND l.key_name <> ALL($1) AND l.key_name IN (SELECT name FROM connection_key) ORDER BY 1`, k.names())
	locked, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if n, names := len(locked), strings.Join(slices.Compact(slices.Clone(locked)), ", "); n > 0 && len(k) == 0 {
		return fmt.Errorf("BERITE_CONNECTION_KEY is missing, but %d saved connection(s) need the key named %s: set it again. "+
			"If it is lost, set a new one (openssl rand -hex 32), and the next start says how to go on", n, names)
	} else if n > 0 {
		return fmt.Errorf("BERITE_CONNECTION_KEY is the key named %s, but %d saved connection(s) need the key named %s: set it to <new key>,<old key>. "+
			"If the old one is lost, 'docker compose run --rm worker worker --new-key %s' (Helm chart: worker.newKey) deletes these logins, and each must be typed in again", k[0].Name(), n, names, k[0].Name())
	}
	var has, public []byte
	if err := pool.QueryRow(ctx, `SELECT public FROM connection_key ORDER BY id DESC LIMIT 1`).Scan(&has); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	name := ""
	if len(k) > 0 {
		name, public = k[0].Name(), k[0].Public()
	}
	if !bytes.Equal(has, public) { // before the next step: whatever is saved from now on has the new key
		if _, err := pool.Exec(ctx, `INSERT INTO connection_key (name, public) VALUES ($1, $2)`, name, public); err != nil {
			return err
		}
	}
	return k.Relock(ctx, pool)
}

// Relock locks what the old key locked with the new one. The worker repeats it: the api may save a login with the old key
// while this runs.
func (k Keys) Relock(ctx context.Context, pool *pgxpool.Pool) error {
	if len(k) < 2 {
		return nil
	}
	type lock struct {
		ID     int64
		Sealed []byte
	}
	rows, _ := pool.Query(ctx, `SELECT connection_id, sealed FROM connection_login WHERE key_name = $1`, k[1].Name())
	old, err := pgx.CollectRows(rows, pgx.RowToStructByPos[lock])
	if err != nil {
		return err
	}
	done := 0
	for _, l := range old {
		sealed, err := k[1].relock(l.Sealed, k[0].Public())
		if err != nil {
			slog.Error("a saved login doesn't open with the old key and keeps it: save it again or delete it", "connection", l.ID)
			continue
		}
		// saved_at stays: it is the same login. sealed: unless somebody has just saved another one
		tag, err := pool.Exec(ctx, `UPDATE connection_login SET sealed = $3, key_name = $4 WHERE connection_id = $1 AND sealed = $2`, l.ID, l.Sealed, sealed, k[0].Name())
		if err != nil {
			return err
		}
		done += int(tag.RowsAffected())
	}
	if len(old) > 0 {
		slog.Info("saved logins locked with the new BERITE_CONNECTION_KEY", "n", done, "left", len(old)-done)
	}
	return nil
}

// Forget is `berite worker --new-key <name>`, for a key that is lost: it deletes the logins that don't open with today's.
// Only if that one has this name, so a typing mistake in the key deletes nothing. It returns what to tell the person.
func (k Keys) Forget(ctx context.Context, pool *pgxpool.Pool, name string) (string, error) {
	if len(k) == 0 {
		return "", errors.New("BERITE_CONNECTION_KEY is missing: set the new key first")
	}
	if k[0].Name() != name {
		// not what was typed: that may be a key
		return fmt.Sprintf("Nothing deleted: BERITE_CONNECTION_KEY is the key named %s, and another name was given.", k[0].Name()), nil
	}
	var deleted []auth.Line
	err := auth.Changes(ctx, pool, func(tx pgx.Tx) ([]auth.Line, error) {
		all, err := rows(ctx, tx)
		if err != nil {
			return nil, err
		}
		for _, r := range all {
			if r.Sealed == nil || k.fits(r) {
				continue
			}
			tag, err := tx.Exec(ctx, `DELETE FROM connection_login WHERE connection_id = $1 AND sealed = $2`, r.ID, r.Sealed)
			if err == nil && tag.RowsAffected() == 1 {
				_, err = tx.Exec(ctx, `INSERT INTO connection_state (connection_id, answer) VALUES ($1, 'lost')
					ON CONFLICT (connection_id) DO UPDATE SET saved_at = NULL, checked_at = now(), answer = 'lost'`, r.ID)
				deleted = append(deleted, r.line("connection.lost"))
			}
			if err != nil {
				return nil, err
			}
		}
		return deleted, nil
	})
	if err != nil {
		return "", err
	}
	if len(deleted) == 0 {
		return "Nothing deleted: every saved login opens with this key.", nil
	}
	return fmt.Sprintf("Deleted: %d login(s) that only the lost key opens. Type each in again in the app, under Integrations.", len(deleted)), nil
}

// row is a saved connection as the database has it. Whoever can write there can change all of it, so nothing but what
// open returns may be used.
type row struct {
	ID       int64
	Kind     string
	Name     string
	Settings []byte
	Sealed   []byte // nil: no lock
	KeyName  string
	SavedAt  *time.Time
	Answer   string // connection_state's for this login
	Checked  *time.Time
}

// joined is each connection that isn't deleted, with its login and what is known about that one.
const joined = `connection c LEFT JOIN connection_login l ON l.connection_id = c.id LEFT JOIN connection_state s ON s.connection_id = c.id
	AND s.saved_at IS NOT DISTINCT FROM l.saved_at WHERE c.deleted_at IS NULL ORDER BY c.id`

func rows(ctx context.Context, db interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}) ([]row, error) {
	r, _ := db.Query(ctx, `SELECT c.id, c.kind, c.name, c.settings, l.sealed, coalesce(l.key_name, ''), l.saved_at, coalesce(s.answer, ''), s.checked_at
		FROM `+joined)
	return pgx.CollectRows(r, pgx.RowToStructByPos[row])
}

// line is a line of the log that the worker writes about r.
func (r row) line(action string) auth.Line {
	return auth.Line{Who: "worker", Via: "server", Action: action, Thing: r.Name, Detail: map[string]any{"connection": r.ID, "kind": r.Kind}}
}

// key is the one that r says it is locked with.
func (k Keys) key(r row) (Key, error) {
	i := slices.Index(k.names(), r.KeyName)
	if i < 0 {
		return Key{}, ErrKey
	}
	return k[i], nil
}

// fits reports whether one of k's keys opens r's lock, whatever is in it.
func (k Keys) fits(r row) bool {
	key, err := k.key(r)
	if err == nil {
		_, err = key.unseal(r.Sealed)
	}
	return err == nil
}

// Saved is a saved connection, as it was locked (Load), or as the row shows it (Shown).
type Saved struct {
	Content
	Name      string
	SavedAt   *time.Time // nil: a public server as it comes with Berite, which has no lock
	LoginSet  bool
	State     string // of connection_state, for this login; "" = not tested
	CheckedAt *time.Time
}

func (r row) saved(c Content, login bool) Saved {
	return Saved{c, r.Name, r.SavedAt, login, r.Answer, r.Checked}
}

// Shown returns the connections for the api, which opens no lock: they have no login, and nobody vouches for the rest. A
// row with settings that Berite never saves is left out.
func Shown(ctx context.Context, pool *pgxpool.Pool) ([]Saved, error) {
	// not sealed: the api can't read that column
	r, _ := pool.Query(ctx, `SELECT c.id, c.kind, c.name, c.settings, NULL::bytea, '', l.saved_at, coalesce(s.answer, ''), s.checked_at, coalesce(l.login_set, false)
		FROM `+joined)
	var out []Saved
	var x row
	var login bool
	_, err := pgx.ForEachRow(r, []any{&x.ID, &x.Kind, &x.Name, &x.Settings, &x.Sealed, &x.KeyName, &x.SavedAt, &x.Answer, &x.Checked, &login}, func() error {
		var settings Values
		empty := Values{}
		for _, f := range kinds[x.Kind].login {
			empty[f.name] = ""
		}
		if json.Unmarshal(x.Settings, &settings) == nil {
			if c, err := Check(x.Kind, settings, empty); err == nil {
				c.ID = x.ID
				out = append(out, x.saved(c, login))
			}
		}
		return nil
	})
	return out, err
}

// public are the servers that come with Berite. They need no lock, because they have no login and nobody else's address.
var public = []Content{{Kind: "github", Settings: Values{"address": "https://github.com"}, Login: Values{"token": ""}},
	{Kind: "gitlab", Settings: Values{"address": "https://gitlab.com", "ca": ""}, Login: Values{"token": ""}}}

func (k Keys) open(r row) (Content, error) {
	if r.Sealed == nil {
		var settings Values
		if json.Unmarshal(r.Settings, &settings) == nil {
			for _, c := range public {
				if c.Kind == r.Kind && reflect.DeepEqual(c.Settings, settings) {
					c.ID = r.ID
					return c, nil
				}
			}
		}
		return Content{}, ErrChanged
	}
	key, err := k.key(r)
	if err != nil {
		return Content{}, err
	}
	return key.Open(r.Sealed, r.ID, r.Kind, r.Settings)
}

// Load returns the saved connections, each read once and then opened. One that isn't what was locked is left out: the app
// shows it as changed, and the log gets a line, once.
func (k Keys) Load(ctx context.Context, pool *pgxpool.Pool) ([]Saved, error) {
	all, err := rows(ctx, pool)
	if err != nil {
		return nil, err
	}
	var out []Saved
	for _, r := range all {
		c, oerr := k.open(r)
		if oerr == nil {
			if r.Answer == "changed" { // somebody put it right again
				r.Answer, r.Checked = "", nil
				_, err = pool.Exec(ctx, `DELETE FROM connection_state WHERE connection_id = $1 AND answer = 'changed'`, r.ID)
			}
			out = append(out, r.saved(c, c.HasLogin()))
		} else if r.Answer != "changed" && r.Answer != "lost" {
			err = auth.Changes(ctx, pool, func(tx pgx.Tx) ([]auth.Line, error) {
				tag, err := tx.Exec(ctx, `INSERT INTO connection_state (connection_id, saved_at, answer) VALUES ($1, $2, 'changed')
					ON CONFLICT (connection_id) DO UPDATE SET saved_at = EXCLUDED.saved_at, checked_at = now(), answer = 'changed'
					WHERE connection_state.answer <> 'changed' OR connection_state.saved_at IS DISTINCT FROM EXCLUDED.saved_at`, r.ID, r.SavedAt)
				if err != nil || tag.RowsAffected() == 0 { // another part of the worker was faster
					return nil, err
				}
				return []auth.Line{r.line("connection.blocked")}, nil
			})
			slog.Warn("a saved connection was changed outside Berite and isn't used: save it again", "connection", r.ID, "err", oerr)
		}
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// SetState stores what a test of the login saved at savedAt found. It never replaces the answer about a newer login, nor
// what Load says about this one.
func SetState(ctx context.Context, pool *pgxpool.Pool, id int64, savedAt *time.Time, answer string) error {
	_, err := pool.Exec(ctx, `INSERT INTO connection_state AS s (connection_id, saved_at, answer) VALUES ($1, $2, $3)
		ON CONFLICT (connection_id) DO UPDATE SET saved_at = EXCLUDED.saved_at, checked_at = now(), answer = EXCLUDED.answer
		WHERE s.saved_at IS NULL AND EXCLUDED.saved_at IS NOT NULL OR s.saved_at < EXCLUDED.saved_at OR s.saved_at = EXCLUDED.saved_at AND s.answer <> 'changed'`, id, savedAt, answer)
	return err
}

// Env is what .env says about a kind. Lines are the settings that stand there, by name; none = nothing does.
type Env struct {
	Kind            string
	Lines           map[string]string
	Settings, Login Values
}

// TakeOver saves each kind's .env lines as a connection, once: its mark stays for ever, so neither a deleted connection
// comes back nor does a later change of a line count. EnvUsed says afterwards which kinds go on from .env: all without a
// key, and with one those whose lines can't be saved. All of it happens or nothing.
func (k Keys) TakeOver(ctx context.Context, pool *pgxpool.Pool, envs []Env) error {
	used := map[string]bool{}
	type state struct{ state, reason string }
	states := map[string]state{}
	return auth.Changes(ctx, pool, func(tx pgx.Tx) (log []auth.Line, err error) {
		for _, e := range envs {
			var lines map[string]string
			var key string
			err := tx.QueryRow(ctx, `SELECT lines, key_name FROM env_takeover WHERE name = $1`, "env:"+e.Kind).Scan(&lines, &key)
			if err == nil {
				st, err := k.compare(ctx, tx, e, lines, key)
				if err != nil {
					return nil, err
				}
				states[e.Kind] = state{state: st}
				continue
			} else if !errors.Is(err, pgx.ErrNoRows) {
				return nil, err
			}
			if len(k) == 0 {
				if used[e.Kind] = true; len(e.Lines) > 0 {
					states[e.Kind] = state{state: "env"}
				}
				continue
			} else if len(e.Lines) == 0 {
				continue
			}
			c, no := Check(e.Kind, e.Settings, e.Login)
			if no != nil {
				used[e.Kind], states[e.Kind] = true, state{"refused", no.Error()}
				slog.Warn(".env lines not saved as a connection, they work as before", "kind", e.Kind, "reason", no)
				continue
			}
			line, err := k.take(ctx, tx, e, c)
			if err != nil {
				return nil, err
			}
			log, states[e.Kind] = append(log, line), state{state: "taken"}
		}
		for _, e := range envs {
			names := []string{}
			for name := range e.Lines {
				// BERITE_GIT_CA_FILE is for two kinds: it can't go while the other one needs it
				if used[e.Kind] || !slices.ContainsFunc(envs, func(o Env) bool { return used[o.Kind] && o.Lines[name] != "" }) {
					names = append(names, name)
				}
			}
			slices.Sort(names)
			st := states[e.Kind]
			if _, err := tx.Exec(ctx, `INSERT INTO env_state (kind, used, state, reason, settings) VALUES ($1, $2, nullif($3, ''), nullif($4, ''), $5)
				ON CONFLICT (kind) DO UPDATE SET used = EXCLUDED.used, state = EXCLUDED.state, reason = EXCLUDED.reason, settings = EXCLUDED.settings`,
				e.Kind, used[e.Kind], st.state, st.reason, names); err != nil {
				return nil, err
			}
			if st.state == "changed" {
				slog.Warn(".env lines changed after they were saved as a connection: not used, change the connection in the app", "kind", e.Kind, "settings", names)
			}
		}
		return log, bind(ctx, tx, used)
	})
}

// onServer (SQL) is true if the repository r is on the server of the connection c: the same host and port, compared
// whole. .env may have given https's port, a connection's address never has it.
const onServer = `c.kind = r.provider AND starts_with(replace(r.url, ':443/', '/'), c.settings->>'address' || '/')`

// bind gives each repository that has none the connection to its server, a saved one first. Those of a kind that works from
// .env have none: github.com and gitlab.com as Berite comes don't count for such a kind.
func bind(ctx context.Context, tx pgx.Tx, used map[string]bool) error {
	env := slices.AppendSeq([]string{}, maps.Keys(used)) // not nil: that is NULL in SQL
	_, err := tx.Exec(ctx, `UPDATE repo r SET connection_id = NULL FROM connection c LEFT JOIN connection_login l ON l.connection_id = c.id
		WHERE c.id = r.connection_id AND c.deleted_at IS NULL AND l.connection_id IS NULL AND r.provider = ANY($1)
		AND c.settings->>'address' IN ('https://github.com', 'https://gitlab.com')`, env)
	if err == nil {
		_, err = tx.Exec(ctx, `UPDATE repo r SET connection_id = (SELECT c.id FROM connection c LEFT JOIN connection_login l ON l.connection_id = c.id
			WHERE c.deleted_at IS NULL AND `+onServer+` ORDER BY l.connection_id IS NULL, c.id LIMIT 1) WHERE r.connection_id IS NULL AND r.provider <> ALL($1)`, env)
	}
	return err
}

// adopt gives the connection id the repositories on its server that have none, or whose own was deleted or has another
// address now. All others keep theirs: it may have another login for the same server.
func adopt(ctx context.Context, tx pgx.Tx, id int64) error {
	_, err := tx.Exec(ctx, `UPDATE repo r SET connection_id = c.id FROM connection c WHERE c.id = $1 AND `+onServer+`
		AND NOT EXISTS (SELECT 1 FROM connection c WHERE c.id = r.connection_id AND c.deleted_at IS NULL AND `+onServer+`)`, id)
	return err
}

// take saves c, which e describes, with its mark.
func (k Keys) take(ctx context.Context, tx pgx.Tx, e Env, c Content) (auth.Line, error) {
	var name string
	// github.com and gitlab.com are there already, without a login
	err := tx.QueryRow(ctx, `SELECT c.id, c.name FROM connection c LEFT JOIN connection_login l ON l.connection_id = c.id
		WHERE c.kind = $1 AND c.settings = $2 AND c.deleted_at IS NULL AND l.connection_id IS NULL ORDER BY c.id LIMIT 1`, c.Kind, c.Settings).Scan(&c.ID, &name)
	if errors.Is(err, pgx.ErrNoRows) {
		host := strings.TrimPrefix(c.Settings["address"].(string), "https://")
		host = host[:min(len(host), 50)] // letters, digits, . - : only; a name has 64 at most
		name = host
		for n, taken := 2, true; taken; n++ {
			if err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM connection WHERE deleted_at IS NULL AND lower(name COLLATE pg_c_utf8) = lower($1 COLLATE pg_c_utf8))`, name).Scan(&taken); err != nil {
				return auth.Line{}, err
			} else if taken {
				name = fmt.Sprintf("%s %d", host, n)
			}
		}
		err = tx.QueryRow(ctx, `INSERT INTO connection (kind, name, settings) VALUES ($1, $2, $3) RETURNING id`, c.Kind, name, c.Settings).Scan(&c.ID)
	}
	if err != nil {
		return auth.Line{}, err
	}
	sealed, err := c.Seal(k[0].Public())
	if err != nil {
		return auth.Line{}, err
	}
	hashes := map[string]string{}
	for setting, value := range e.Lines {
		hashes[setting] = k[0].hash(setting, value)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO connection_login (connection_id, sealed, key_name, login_set) VALUES ($1, $2, $3, $4)`, c.ID, sealed, k[0].Name(), c.HasLogin()); err == nil {
		_, err = tx.Exec(ctx, `INSERT INTO env_takeover (name, connection_id, address, lines, key_name) VALUES ($1, $2, $3, $4, $5)`, "env:"+e.Kind, c.ID, c.Settings["address"], hashes, k[0].Name())
	}
	l := row{ID: c.ID, Kind: c.Kind, Name: name}.line("connection.add")
	maps.Copy(l.Detail, map[string]any{"address": c.Settings["address"], "login": c.HasLogin(), "from": ".env"})
	return l, err
}

// compare says what became of lines that were taken over: "" = gone, taken = the same ones, or changed. After a change of
// the key it stores new hashes.
func (k Keys) compare(ctx context.Context, tx pgx.Tx, e Env, hashes map[string]string, keyName string) (string, error) {
	if len(e.Lines) == 0 {
		return "", nil
	}
	if len(k) == 0 {
		return "taken", nil // the hashes say nothing without the key
	}
	// -1: that key is lost, so what stands there now counts as what was taken over
	i := slices.Index(k.names(), keyName)
	state, next := "taken", map[string]string{}
	for setting := range hashes {
		next[setting] = "" // matches nothing: a line that isn't there now can't get a new hash
	}
	for setting, value := range e.Lines {
		if i >= 0 && hashes[setting] != k[i].hash(setting, value) {
			state, next[setting] = "changed", ""
		} else {
			next[setting] = k[0].hash(setting, value)
		}
	}
	if i == 0 {
		return state, nil
	}
	_, err := tx.Exec(ctx, `UPDATE env_takeover SET lines = $2, key_name = $3 WHERE name = $1`, "env:"+e.Kind, next, k[0].Name())
	return state, err
}

// EnvUsed says which kinds work from .env, as the worker reported it. A kind that isn't there: no worker of this version
// has started yet, and it does.
func EnvUsed(ctx context.Context, pool *pgxpool.Pool) (map[string]bool, error) {
	used := map[string]bool{}
	for kind := range kinds {
		used[kind] = true
	}
	var kind string
	var on bool
	r, _ := pool.Query(ctx, `SELECT kind, used FROM env_state`)
	_, err := pgx.ForEachRow(r, []any{&kind, &on}, func() error { used[kind] = on; return nil })
	return used, err
}

// TakenOver is the connection that was saved from .env's lines for this kind, and the address it had then; 0 = none was.
func TakenOver(ctx context.Context, pool *pgxpool.Pool, kind string) (id int64, address string, err error) {
	err = pool.QueryRow(ctx, `SELECT connection_id, address FROM env_takeover WHERE name = $1`, "env:"+kind).Scan(&id, &address)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return id, address, err
}
