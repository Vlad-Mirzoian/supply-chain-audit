package common

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/BurntSushi/toml"
)

// The decoders of Go accept a key in any case: "Version" sets the field of
// "version". npm, uv and the other package managers do not know such a key, so
// a lockfile could show ssca other packages than those that are installed. The
// two functions below take only the exact keys. They return the paths of the
// keys that Go would have accepted; the graph mentions them (KeyNote).

// DecodeJSON decodes a manifest or lockfile in JSON.
func DecodeJSON(b []byte, v any) ([]string, error) {
	if err := jsonv2.Unmarshal(b, v, json.DefaultOptionsV1(), jsonv2.MatchCaseInsensitiveNames(false)); err != nil {
		return nil, err
	}
	w := keyWalk{dec: jsontext.NewDecoder(bytes.NewReader(b), jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))}
	if err := w.value(reflect.TypeOf(v)); err != nil {
		return nil, err
	}
	return w.odd, nil
}

// DecodeTOML decodes a manifest or lockfile in TOML.
func DecodeTOML(file string, v any) ([]string, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if _, err := toml.Decode(string(b), &doc); err != nil {
		return nil, err
	}
	odd := dropOddKeys(doc, reflect.TypeOf(v), "")
	if len(odd) > 0 {
		var buf bytes.Buffer
		if err := toml.NewEncoder(&buf).Encode(doc); err != nil {
			return nil, err
		}
		b = buf.Bytes()
	}
	_, err = toml.Decode(string(b), v)
	slices.Sort(odd)
	return odd, err
}

// KeyNote is the note about the keys that DecodeJSON or DecodeTOML left out.
func KeyNote(file string, odd []string) string {
	more := ""
	if n := len(odd) - 5; n > 0 {
		odd, more = odd[:5], fmt.Sprintf(", … %d more", n)
	}
	return fmt.Sprintf("%s: keys in another case than the format defines were ignored, as the package manager does: %s%s",
		file, strings.Join(odd, ", "), more)
}

// keyWalk reads a JSON text along the type that it is decoded into.
type keyWalk struct {
	dec *jsontext.Decoder
	odd []string
}

func (w *keyWalk) value(t reflect.Type) error {
	switch t, k := deref(t), w.dec.PeekKind(); {
	case t != nil && k == '{' && (t.Kind() == reflect.Struct || t.Kind() == reflect.Map):
		return w.object(t)
	case t != nil && k == '[' && t.Kind() == reflect.Slice:
		return w.items(func() error { return w.value(t.Elem()) })
	}
	return w.dec.SkipValue()
}

func (w *keyWalk) object(t reflect.Type) error {
	return w.items(func() error {
		tok, err := w.dec.ReadToken()
		if err != nil {
			return err
		}
		if t.Kind() == reflect.Map {
			return w.value(t.Elem())
		}
		ft, exact := field(t, "json", tok.String())
		if !exact {
			if ft != nil {
				w.odd = append(w.odd, strings.ReplaceAll(strings.TrimPrefix(string(w.dec.StackPointer()), "/"), "~1", "/"))
			}
			return w.dec.SkipValue()
		}
		return w.value(ft)
	})
}

// items reads the opening bracket, every member with next, and the closing one.
func (w *keyWalk) items(next func() error) error {
	if _, err := w.dec.ReadToken(); err != nil {
		return err
	}
	for {
		switch w.dec.PeekKind() {
		case '}', ']':
			_, err := w.dec.ReadToken()
			return err
		case 0: // the text ends or is not JSON; ReadToken names the error
			if _, err := w.dec.ReadToken(); err != nil && err != io.EOF {
				return err
			}
			return io.ErrUnexpectedEOF
		}
		if err := next(); err != nil {
			return err
		}
	}
}

// dropOddKeys removes the keys from a decoded TOML value that match a field of
// t only without regard to case, and returns their paths.
func dropOddKeys(v any, t reflect.Type, path string) []string {
	t = deref(t)
	if t == nil {
		return nil
	}
	var odd []string
	switch x := v.(type) {
	case map[string]any:
		for k, sub := range x {
			ft, exact := t, true
			switch t.Kind() {
			case reflect.Map:
				ft = t.Elem()
			case reflect.Struct:
				ft, exact = field(t, "toml", k)
			}
			if ft != nil && !exact {
				delete(x, k)
				odd = append(odd, path+k)
			} else if exact {
				odd = append(odd, dropOddKeys(sub, ft, path+k+"/")...)
			}
		}
	case []map[string]any:
		for i, sub := range x {
			odd = append(odd, dropOddKeys(sub, elem(t), path+strconv.Itoa(i)+"/")...)
		}
	case []any:
		for i, sub := range x {
			odd = append(odd, dropOddKeys(sub, elem(t), path+strconv.Itoa(i)+"/")...)
		}
	}
	return odd
}

func deref(t reflect.Type) reflect.Type {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t
}

func elem(t reflect.Type) reflect.Type {
	if t.Kind() == reflect.Slice {
		return t.Elem()
	}
	return nil
}

type fieldKey struct {
	t   reflect.Type
	tag string
}

var fieldCache sync.Map // fieldKey -> map[string]reflect.Type

// field returns the type of the struct field that a key sets, and whether the
// key is spelled exactly like the tag of the field.
func field(t reflect.Type, tag, key string) (reflect.Type, bool) {
	m, ok := fieldCache.Load(fieldKey{t, tag})
	if !ok {
		fields := map[string]reflect.Type{}
		for _, f := range reflect.VisibleFields(t) {
			if name, _, _ := strings.Cut(f.Tag.Get(tag), ","); name != "" && name != "-" {
				fields[name] = f.Type
			}
		}
		m, _ = fieldCache.LoadOrStore(fieldKey{t, tag}, fields)
	}
	fields := m.(map[string]reflect.Type)
	if ft, ok := fields[key]; ok {
		return ft, true
	}
	for name, ft := range fields {
		if strings.EqualFold(name, key) {
			return ft, false
		}
	}
	return nil, false
}
