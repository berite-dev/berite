// Package jsonstream walks a large JSON document token by token and decodes only the array elements asked for,
// so report size does not drive memory use (green-coding.md: no ReadAll).
package jsonstream

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Each reads one JSON object from r and calls fn for every element of the array found by following keys:
// keys[0] names an array in the top-level object, each of its elements is an object in which keys[1] names an
// array, and so on. fn gets the decoder positioned before one element and must consume exactly one value
// (dec.Decode). Missing keys and null arrays are empty; everything else is skipped without being buffered.
func Each(r io.Reader, fn func(*json.Decoder) error, keys ...string) error {
	return walk(json.NewDecoder(r), keys, fn)
}

func walk(dec *json.Decoder, keys []string, fn func(*json.Decoder) error) error {
	if err := delim(dec, '{'); err != nil {
		return err
	}
	return fields(dec, keys, fn)
}

// fields walks the members of an object whose '{' was read, through its '}'. A key written "name{}" names an
// object on the path (Grant's "run": {…}), which is entered with the remaining keys; any other key names an array.
func fields(dec *json.Decoder, keys []string, fn func(*json.Decoder) error) error {
	key, object := strings.CutSuffix(keys[0], "{}")
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		if t != key {
			if err := skip(dec); err != nil {
				return err
			}
			continue
		}
		t, err = dec.Token()
		if err != nil {
			return err
		}
		if t == nil {
			continue // "key": null
		}
		if object && len(keys) > 1 {
			if t != json.Delim('{') {
				return fmt.Errorf("json: %q: expected an object, got %s", key, desc(t))
			}
			if err := fields(dec, keys[1:], fn); err != nil {
				return err
			}
			continue
		}
		if t != json.Delim('[') {
			return fmt.Errorf("json: %q: expected an array, got %s", key, desc(t))
		}
		for dec.More() {
			if len(keys) == 1 {
				err = fn(dec)
			} else {
				err = walk(dec, keys[1:], fn)
			}
			if err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil { // ']'
			return err
		}
	}
	_, err := dec.Token() // '}'
	return err
}

func delim(dec *json.Decoder, want json.Delim) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if t != want {
		return fmt.Errorf("json: expected %q, got %s", want, desc(t))
	}
	return nil
}

// Object reads one JSON object (null = empty) and calls fn with each key; fn must consume exactly that key's value
// (Skip, Array, Object or dec.Decode).
func Object(dec *json.Decoder, fn func(key string) error) error {
	t, err := dec.Token()
	if err != nil || t == nil {
		return err
	}
	if t != json.Delim('{') {
		return fmt.Errorf("json: expected an object, got %s", desc(t))
	}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return err
		}
		if err := fn(k.(string)); err != nil {
			return err
		}
	}
	_, err = dec.Token() // '}'
	return err
}

// Array reads one JSON array (null = empty) and calls fn once per element; fn must consume exactly one value.
func Array(dec *json.Decoder, fn func() error) error {
	t, err := dec.Token()
	if err != nil || t == nil {
		return err
	}
	if t != json.Delim('[') {
		return fmt.Errorf("json: expected an array, got %s", desc(t))
	}
	for dec.More() {
		if err := fn(); err != nil {
			return err
		}
	}
	_, err = dec.Token() // ']'
	return err
}

// Skip consumes one JSON value token by token, without allocating it.
func Skip(dec *json.Decoder) error { return skip(dec) }

func skip(dec *json.Decoder) error {
	depth := 0
	for {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return nil
		}
	}
}

// desc names a token for an error message without quoting a string's text: it can be untrusted and up to the
// caller's string cap long (D41-02).
func desc(t json.Token) string {
	if _, ok := t.(string); ok {
		return "a string"
	}
	return fmt.Sprint(t)
}
