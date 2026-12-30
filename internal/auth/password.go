package auth

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"hash/maphash"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	rounds = 600_000

	maxTries  = 10
	tryWindow = 15 * time.Minute
	maxQueue  = 10
	maxSeats  = 2 // of one account in the place for people Berite knows
	counters  = 4096
)

var b64 = base64.RawStdEncoding

// nobody is checked for a name without a password, so that it takes as long as a real one.
var nobody = stored(make([]byte, 16), make([]byte, sha256.Size))

func stored(salt, hash []byte) string {
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", rounds, b64.EncodeToString(salt), b64.EncodeToString(hash))
}

func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	hash, err := pbkdf2.Key(sha256.New, password, salt, rounds, sha256.Size)
	return stored(salt, hash), err
}

// rightPassword compares password with what hashPassword returned.
func rightPassword(hash, password string) bool {
	known := hash != ""
	if !known {
		hash = nobody
	}
	p := strings.Split(hash, "$")
	if len(p) != 4 || p[0] != "pbkdf2-sha256" {
		return false
	}
	n, err1 := strconv.Atoi(p[1])
	salt, err2 := b64.DecodeString(p[2])
	want, err3 := b64.DecodeString(p[3])
	if err1 != nil || err2 != nil || err3 != nil || n < 1 || len(want) != sha256.Size {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, n, len(want))
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1 && known
}

func checkNewPassword(password string) error {
	if n := utf8.RuneCountInString(password); n < 15 || n > 200 {
		return refusal{400, "the password needs 15 to 200 characters"}
	}
	return nil
}

// place is where passwords are checked, one at a time, with its own counters of wrong ones.
type place struct {
	turn   chan struct{}
	inside atomic.Int32 // the one being checked and those who wait
	seed   maphash.Seed

	mu    sync.Mutex
	seats map[int64]int   // by account, only where people are known: a right password isn't counted as a try
	tries [counters]tries // fixed, so made-up names can't fill the memory; names that share one also share its count
}

type tries struct {
	first time.Time
	n     int
}

func newPlace() *place {
	return &place{turn: make(chan struct{}, 1), seed: maphash.MakeSeed(), seats: map[int64]int{}}
}

// enter takes a seat for account, or returns false if it has all it may have: nobody keeps the others waiting by signing
// in without a pause.
func (p *place) enter(account int64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.seats[account] == maxSeats {
		return false
	}
	p.seats[account]++
	return true
}

func (p *place) leave(account int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.seats[account]--; p.seats[account] == 0 {
		delete(p.seats, account)
	}
}

// check runs right and counts a false under key. It returns a later while key has used up its tries or too many wait.
// now and unlocked (earlier tries don't count) both come from the database's clock.
func (p *place) check(ctx context.Context, key string, now, unlocked time.Time, right func() bool) (bool, error) {
	t := &p.tries[maphash.String(p.seed, key)%counters]
	if err := p.wait(t, now, unlocked); err != nil {
		return false, err
	}
	defer p.inside.Add(-1)
	if p.inside.Add(1) > 1+maxQueue {
		return false, later{after: 5 * time.Second}
	}
	select {
	case p.turn <- struct{}{}:
	case <-ctx.Done():
		return false, ctx.Err()
	}
	defer func() { <-p.turn }()
	if err := p.wait(t, now, unlocked); err != nil { // those before it may have used up the tries
		return false, err
	}
	if right() {
		return true, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if t.n == 0 {
		t.first = now
	}
	t.n++
	return false, nil
}

func (p *place) wait(t *tries, now, unlocked time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	end := t.first.Add(tryWindow)
	if !now.Before(end) || !t.first.After(unlocked) {
		*t = tries{}
	}
	if t.n >= maxTries {
		return later{end.Sub(now), true}
	}
	return nil
}
