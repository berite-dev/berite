package scan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/auth"
)

// listProxies are the sandboxes' proxies, by host name in their URL and folder in ProxyDir. Each lets through only what
// the worker writes into its list: the server of the running scan (format: deploy/git-proxy/entrypoint.sh).
var listProxies = []string{"git-proxy", "cloud-proxy", "fetch-proxy"}

// apiProxy is the worker's own way to the APIs of Git servers, tickets and chat (HTTPS_PROXY). Its list holds all of them.
const apiProxy = "git-api-proxy"

// listWait is how long a proxy may take to open a list; it looks every second. A var for the tests.
var listWait = 10 * time.Second

// openProxy makes the proxy at proxyURL let through what lines say, waits until it does, and returns what closes it
// again. ctx is the sandbox's: should this worker die, the list ends by itself a minute after ctx's time limit. Without
// a proxy, or with one that isn't Berite's, there is no list and no wait.
func (s *Service) openProxy(ctx context.Context, proxyURL string, lines ...string) (closeProxy func(), err error) {
	name := strings.Join(hostOf(proxyURL), "")
	if s.ProxyDir == "" || !slices.Contains(listProxies, name) {
		return func() {}, nil
	}
	dir, start := filepath.Join(s.ProxyDir, name), time.Now()
	end, _ := ctx.Deadline() // none: long over, so the proxy refuses it
	number, err := s.putList(ctx, dir, end.Add(time.Minute), lines...)
	if err == nil {
		err = waitList(ctx, dir, number)
	}
	if err != nil {
		emptyList(dir) // it may still take the list later
		return nil, &classErr{"proxy_not_ready", fmt.Errorf("%s didn't open for this scan: %w. Check that it runs, and restart the proxies", name, err)}
	}
	slog.Info("proxy open", "proxy", name, "list", lines, "waited", time.Since(start).Round(time.Millisecond))
	return func() { emptyList(dir) }, nil
}

// waitList returns once the proxy with the folder dir has opened the list number, or says why it didn't.
func waitList(ctx context.Context, dir, number string) error {
	wait, cancel := context.WithTimeout(ctx, listWait)
	defer cancel()
	for {
		switch proxyAnswer(dir, number) {
		case "ok":
			return nil
		case "bad":
			return errors.New("it refused the address, its log says why (ports 80, 3128 and 10250 are never allowed)")
		}
		select {
		case <-wait.Done():
			if err := ctx.Err(); err != nil {
				return err
			}
			return fmt.Errorf("no answer within %s", listWait)
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// apiSlot is for who changes git-api-proxy's list: an older state must not replace a newer one.
var apiSlot = make(chan struct{}, 1)

// forEver is the end time of git-api-proxy's list, the last one a proxy takes: only the worker uses that proxy.
var forEver = time.Unix(9999999999, 0)

// apiHosts are gitHosts, once git-api-proxy lets the worker reach them. It is asked before each call, so a login that was
// just saved works, and the address of a deleted one is closed.
func (s *Service) apiHosts(ctx context.Context) (hosts []GitHost, err error) {
	if s.ProxyDir == "" || !slices.Equal(hostOf(s.APIProxy), []string{apiProxy}) {
		return s.gitHosts(ctx)
	}
	dir := filepath.Join(s.ProxyDir, apiProxy)
	err = inSlot(ctx, apiSlot, func(ctx context.Context) error {
		if hosts, err = s.gitHosts(ctx); err != nil {
			return err
		}
		lines := s.apiLines(hosts)
		b, _ := os.ReadFile(filepath.Join(dir, "in", "list")) // only the worker writes it
		first, has, _ := strings.Cut(string(b), "\n")
		number, end, _ := strings.Cut(first, " ")
		// bad: a proxy that was too busy to take this list stays closed until it gets another one
		if want := strings.Join(append(lines, ""), "\n"); has != want || end != strconv.FormatInt(forEver.Unix(), 10) || proxyAnswer(dir, number) == "bad" {
			if number, err = s.putList(ctx, dir, forEver, lines...); err != nil {
				return err
			}
			slog.Info("proxy list written", "proxy", apiProxy, "list", lines)
		}
		return waitList(ctx, dir, number)
	})
	if err != nil {
		return nil, fmt.Errorf("%s isn't ready: %w", apiProxy, err)
	}
	return hosts, nil
}

// apiLines are what git-api-proxy may let through: the API of each Git server with a login, and the tickets' and the
// chat's addresses from .env.
func (s *Service) apiLines(hosts []GitHost) []string {
	var out []string
	add := func(host string) {
		if host == "" {
			return
		}
		// one line that the proxy refuses would close it for all the others
		if _, port, _ := strings.Cut(hostPort(host), ":"); slices.Contains([]string{"80", "3128", "10250"}, port) {
			slog.Error("Berite never connects to this port: left out", "address", host)
			return
		}
		out = append(out, "host "+hostPort(host))
	}
	for _, h := range hosts {
		if h.Token != "" {
			add(h.apiHost())
		}
	}
	for _, h := range []string{s.OpenProject.Host, s.Taiga.Host, s.Chat.Host} {
		add(h)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// putList writes every list that opens something. Each address that was never on one is in the log first.
func (s *Service) putList(ctx context.Context, dir string, end time.Time, lines ...string) (number string, err error) {
	if err := reportFirst(s, ctx, true, lines...); err != nil {
		return "", fmt.Errorf("new address not reported: %w", err)
	}
	return writeList(dir, end, lines...)
}

// reportFirst is report. A var for the tests without a database.
var reportFirst = (*Service).report

// report writes a line into the log, and so into the worker's output, for each address in a list's lines that Berite never
// connected to before. tell: the chat gets a message too. That is for saved connections: only the server's owner writes .env.
func (s *Service) report(ctx context.Context, tell bool, lines ...string) error {
	var all []string
	for _, l := range lines {
		all = append(all, strings.TrimPrefix(l, "host "))
	}
	if len(all) == 0 {
		return nil
	}
	tell = tell && s.Chat.alertsOn()
	n := 0
	err := auth.Changes(ctx, s.Pool, func(tx pgx.Tx) (log []auth.Line, err error) {
		rows, _ := tx.Query(ctx, `INSERT INTO known_address (address, told_at) SELECT DISTINCT a, CASE WHEN $2 THEN NULL ELSE now() END FROM unnest($1::text[]) a
			ORDER BY a ON CONFLICT DO NOTHING RETURNING address`, all, tell)
		added, err := pgx.CollectRows(rows, pgx.RowTo[string])
		for _, a := range added {
			log = append(log, auth.Line{Who: "worker", Via: "server", Action: "address.new", Thing: a})
		}
		n = len(added)
		return log, err
	})
	if err == nil && tell && n > 0 {
		go s.tellChat(context.WithoutCancel(ctx))
	}
	return err
}

// telling is for who tells the chat, so it hears of an address once.
var telling = make(chan struct{}, 1)

// tellChat sends one message about the addresses the chat doesn't know yet. What isn't sent is tried again by FollowConnections.
func (s *Service) tellChat(ctx context.Context) {
	if !s.Chat.alertsOn() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	err := inSlot(ctx, telling, func(ctx context.Context) error {
		rows, _ := s.Pool.Query(ctx, `SELECT address FROM known_address WHERE told_at IS NULL ORDER BY reported_at, address`)
		all, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil || len(all) == 0 {
			return err
		}
		const most = 10
		var b strings.Builder
		b.WriteString("[Berite] **Berite now connects to a new address**\n\n")
		for _, a := range all[:min(len(all), most)] {
			b.WriteString("- " + mdText(a, 120) + "\n")
		}
		if len(all) > most {
			fmt.Fprintf(&b, "\nand %d more.\n", len(all)-most)
		}
		b.WriteString("\nIf nobody in your team added it, somebody else did. An Admin can look at the connections and the log.")
		if class, msg := s.chatPost(ctx, mxTxn("berite-address-", strings.Join(all, " ")), b.String()); class != "" {
			return errors.New(class + ": " + msg)
		}
		_, err = s.Pool.Exec(ctx, `UPDATE known_address SET told_at = now() WHERE address = ANY($1)`, all)
		return err
	})
	if err != nil {
		slog.Warn("the chat wasn't told about a new address, trying again", "err", err)
	}
}

// EmptyLists closes every proxy with a list: a worker that died in the middle of a scan left one open. Only before the
// first job, like RemoveTokens.
func (s *Service) EmptyLists() {
	if s.ProxyDir == "" {
		return
	}
	for _, name := range append(slices.Clone(listProxies), apiProxy) {
		emptyList(filepath.Join(s.ProxyDir, name))
	}
}

// emptyList closes the proxy with the folder dir. It waits for nothing: the next list has a number of its own.
func emptyList(dir string) {
	_, err := writeList(dir, time.Unix(0, 0))
	if err == nil {
		return
	}
	// a full disk still lets a file be deleted, and without a list nothing is open either
	if rerr := os.Remove(filepath.Join(dir, "in", "list")); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
		slog.Error("a proxy's list not emptied, it stays open until its end time", "proxy", filepath.Base(dir), "err", errors.Join(err, rerr))
	}
}

// writeList puts a list into dir's in, whole or not at all, and returns its number, which the proxy repeats in its answer.
func writeList(dir string, end time.Time, lines ...string) (number string, err error) {
	number = strconv.FormatInt(time.Now().UnixNano(), 10) // new each time: a proxy ignores a number it has
	text := fmt.Sprintf("%s %d\n", number, end.Unix())
	for _, l := range lines {
		text += l + "\n"
	}
	tmp := filepath.Join(dir, "in", "new")
	if err = os.WriteFile(tmp, []byte(text), 0o644); err == nil {
		err = os.Chmod(tmp, 0o644) // whatever the umask: on Compose the proxy is neither this user nor in its group
	}
	if err == nil {
		err = os.Rename(tmp, filepath.Join(dir, "in", "list"))
	}
	return number, err
}

// proxyAnswer is the proxy's answer to the list number: ok, bad, or something else while there is none. A proxy talks to
// sandboxes, so nothing it leaves there may lead the worker to another file or hold it up.
func proxyAnswer(dir, number string) string {
	f, err := os.OpenFile(filepath.Join(dir, "out", "taken"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(f, 64))
	n, said, _ := strings.Cut(strings.TrimSpace(string(b)), " ")
	if n != number {
		return ""
	}
	return said
}
