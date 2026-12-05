package jsonstream

import (
	"encoding/json"
	"fmt"
	"io"
)

// Guard's caps on untrusted JSON: nesting, bytes per string, per number/true/false/null, and bytes and commas per
// value read with Guard.Decode (each is decoded whole; a 2 MiB array of empty objects decodes to ~60 MB).
const (
	MaxDepth   = 64
	MaxString  = 1 << 20
	MaxLiteral = 64
	MaxValue   = 2 << 20
	MaxItems   = 50000
)

// LimitError is one of Guard's caps; Error() names the cap and never quotes the input.
type LimitError struct{ msg string }

func (e *LimitError) Error() string { return e.msg }

var (
	errDeep    = &LimitError{fmt.Sprintf("JSON nested deeper than %d levels", MaxDepth)}
	errString  = &LimitError{fmt.Sprintf("a JSON string over %d MiB", MaxString>>20)}
	errLiteral = &LimitError{fmt.Sprintf("a JSON number or literal over %d bytes", MaxLiteral)}
	errValue   = &LimitError{fmt.Sprintf("a JSON value over %d MiB", MaxValue>>20)}
	errItems   = &LimitError{fmt.Sprintf("a JSON value with over %d items", MaxItems)}
)

// Guard sits between an untrusted body and its json.Decoder, which buffers leading whitespace and whole tokens: it
// keeps one byte of each whitespace run outside strings and fails once the JSON nests deeper than MaxDepth, a string
// runs over MaxString bytes, a literal over MaxLiteral, more than MaxOpens objects and arrays begin or arrays hold more
// than MaxArrayItems commas in the whole document (0 = no cap; a "" or {} item decodes to many times its 3 bytes), or
// a value read with Decode over MaxValue bytes or MaxItems commas. That failure is also kept in Limit, since a caller
// may turn a decode error into its own message; the body's own read error is kept in ReadErr.
type Guard struct {
	R             io.Reader
	MaxOpens      int
	MaxArrayItems int
	First         byte  // the first byte that isn't whitespace
	Raw           int64 // bytes read from R
	ReadErr       error
	Limit         *LimitError

	out                              int64 // bytes passed on
	depth, str, lit, opens, arrItems int
	arrays                           uint64 // bit d-1 set: the container at depth d is an array (depth ≤ MaxDepth = 64)
	inStr, esc, space                bool
	limited                          bool
	budget, items                    int
}

// Decode reads one value into v, failing once it (with the decoder's read-ahead) runs over MaxValue bytes or
// MaxItems commas.
func (g *Guard) Decode(dec *json.Decoder, v any) error {
	g.limited, g.budget, g.items = true, MaxValue, MaxItems
	defer func() { g.limited = false }()
	return dec.Decode(v)
}

// Near is the body offset of the decoder's position, give or take the whitespace the guard dropped in its read-ahead.
func (g *Guard) Near(dec *json.Decoder) int64 { return g.Raw - (g.out - dec.InputOffset()) }

func (g *Guard) fail(e *LimitError) (int, error) {
	g.Limit = e
	return 0, e
}

func (g *Guard) Read(p []byte) (int, error) {
	if len(p) > 4096 { // small reads: the decoder's read-ahead stays small, so the caps hold per value
		p = p[:4096]
	}
	for {
		n, err := g.R.Read(p)
		g.Raw += int64(n)
		if err != nil && err != io.EOF {
			g.ReadErr = err
		}
		w := 0
		for _, c := range p[:n] {
			switch {
			case g.inStr:
				if g.str++; g.str > MaxString {
					return g.fail(errString)
				}
				switch {
				case g.esc:
					g.esc = false
				case c == '\\':
					g.esc = true
				case c == '"':
					g.inStr = false
				}
			case c == ' ' || c == '\t' || c == '\n' || c == '\r':
				g.lit = 0
				if g.space {
					continue
				}
				g.space = true
				p[w] = c
				w++
				continue
			case g.First == 0:
				g.First = c
				fallthrough
			default:
				switch c {
				case '"':
					g.inStr, g.str = true, 0
				case '{', '[':
					if g.depth++; g.depth > MaxDepth {
						return g.fail(errDeep)
					}
					if g.opens++; g.MaxOpens > 0 && g.opens > g.MaxOpens {
						return g.fail(&LimitError{fmt.Sprintf("more than %d JSON objects and arrays", g.MaxOpens)})
					}
					if g.depth > 0 { // malformed input can close more than it opened
						bit := uint64(1) << (g.depth - 1)
						if g.arrays &^= bit; c == '[' {
							g.arrays |= bit
						}
					}
				case '}', ']':
					g.depth--
				case ',':
					if g.items--; g.limited && g.items < 0 {
						return g.fail(errItems)
					}
					if g.depth > 0 && g.arrays>>(g.depth-1)&1 == 1 {
						if g.arrItems++; g.MaxArrayItems > 0 && g.arrItems > g.MaxArrayItems {
							return g.fail(&LimitError{fmt.Sprintf("more than %d JSON array items", g.MaxArrayItems)})
						}
					}
				case ':':
				default:
					if g.lit++; g.lit > MaxLiteral {
						return g.fail(errLiteral)
					}
					g.space = false
					p[w] = c
					w++
					continue
				}
			}
			g.lit, g.space = 0, false
			p[w] = c
			w++
		}
		g.out += int64(w)
		if g.limited {
			if g.budget -= w; g.budget < 0 {
				return g.fail(errValue)
			}
		}
		if w > 0 || err != nil {
			return w, err
		}
	}
}
