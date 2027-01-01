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
)

// listProxies are the sandboxes' proxies, by host name in their URL and folder in ProxyDir. Each lets through only what
// the worker writes into its list: the server of the running scan (format: deploy/git-proxy/entrypoint.sh).
var listProxies = []string{"git-proxy", "cloud-proxy", "fetch-proxy"}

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
	number, err := writeList(dir, end.Add(time.Minute), lines...)
	wait, cancel := context.WithTimeout(ctx, listWait)
	defer cancel()
	for err == nil {
		switch proxyAnswer(dir, number) {
		case "ok":
			slog.Info("proxy open", "proxy", name, "list", lines, "waited", time.Since(start).Round(time.Millisecond))
			return func() { emptyList(dir) }, nil
		case "bad":
			err = errors.New("it refused the address, its log says why (ports 80, 3128 and 10250 are never allowed)")
		default:
			select {
			case <-wait.Done():
				if err = ctx.Err(); err == nil {
					err = fmt.Errorf("no answer within %s", listWait)
				}
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	emptyList(dir) // it may still take the list later
	return nil, &classErr{"proxy_not_ready", fmt.Errorf("%s didn't open for this scan: %w. Check that it runs, and restart the proxies", name, err)}
}

// EmptyLists closes every sandbox's proxy: a worker that died in the middle of a scan left one open. Only before the
// first job, like RemoveTokens.
func (s *Service) EmptyLists() {
	if s.ProxyDir == "" {
		return
	}
	for _, name := range listProxies {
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
