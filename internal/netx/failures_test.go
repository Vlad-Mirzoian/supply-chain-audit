package netx

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// endless is a body that never ends, broken one that stops in the middle.
type endless struct{}

func (endless) Read(p []byte) (int, error) { return len(p), nil }

type broken struct{}

func (broken) Read(p []byte) (int, error) { return copy(p, "{"), errors.New("connection reset") }

// What goes wrong with a request is an error with its reason: no answer is
// taken for "not found", and nothing is stored in the cache.
func TestFailedRequests(t *testing.T) {
	old := sleep
	sleep = func(context.Context, time.Duration) error { return nil }
	defer func() { sleep = old }()
	answer := func(status int, body io.Reader) transport {
		return func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(body), Request: r}, nil
		}
	}
	for _, c := range []struct {
		name, method, url, want string
		web                     transport
		requests                int64
	}{
		{"address that cannot be read", "GET", "http://%zz", "invalid URL escape", nil, 0},
		{"method that does not exist", "BAD METHOD", "https://h.example/", "invalid method", nil, 0},
		{"no connection", "GET", "https://h.example/", "no route", func(*http.Request) (*http.Response, error) { return nil, errors.New("no route") }, 4},
		{"connection lost in the body", "GET", "https://h.example/", "connection reset", answer(200, broken{}), 4},
		{"server error", "GET", "https://h.example/", "https://h.example/: HTTP 503", answer(503, strings.NewReader("")), 4},
		{"refused", "GET", "https://h.example/", "https://h.example/: HTTP 403", answer(403, strings.NewReader("")), 1},
		{"response without an end", "GET", "https://h.example/", "response from h.example exceeds size limit", answer(200, endless{}), 1},
	} {
		dir := t.TempDir()
		cl := New(dir, false)
		cl.HTTP = &http.Client{Transport: c.web}
		b, err := cl.Do(context.Background(), c.method, c.url, nil, "")
		if err == nil || !strings.Contains(err.Error(), c.want) || errors.Is(err, ErrNotFound) || b != nil {
			t.Errorf("%s: %q, %v", c.name, b, err)
		}
		if n := cl.Requests.Load(); n != c.requests {
			t.Errorf("%s: %d requests, want %d", c.name, n, c.requests)
		}
		if es, _ := os.ReadDir(dir); len(es) != 0 {
			t.Errorf("%s: stored in the cache", c.name)
		}
	}
}

// "Not found" and "gone" are the same answer from the server and from the
// cache. Before, a cached "gone" was read as an empty document.
func TestNotFoundFromCache(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusGone} {
		cl := New(t.TempDir(), false)
		cl.HTTP = &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("no")), Request: r}, nil
		})}
		for range 2 {
			if b, err := cl.Get(context.Background(), "https://h.example/", ""); !errors.Is(err, ErrNotFound) || b != nil {
				t.Errorf("%d: %q, %v", status, b, err)
			}
		}
		if cl.Requests.Load() != 1 || cl.CacheHits.Load() != 1 {
			t.Errorf("%d: %d requests, %d from the cache", status, cl.Requests.Load(), cl.CacheHits.Load())
		}
	}
}

// A cancelled run stops while it waits: for a free place among the requests to
// the host, before the next attempt and after "try later".
func TestCancelledRequests(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cl := New("", false)
	for range cap(cl.sem("h.example")) {
		cl.sem("h.example") <- struct{}{}
	}
	if _, err := cl.Get(ctx, "https://h.example/", ""); !errors.Is(err, context.Canceled) || cl.Requests.Load() != 0 {
		t.Errorf("no free place: %v after %d requests", err, cl.Requests.Load())
	}
	for name, web := range map[string]transport{
		"no connection": func(*http.Request) (*http.Response, error) { return nil, errors.New("no route") },
		"try later": func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 429, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
		},
	} {
		ctx, cancel := context.WithCancel(context.Background())
		cl := New("", false)
		cl.HTTP = &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
			cancel() // while the request is on its way
			return web(r)
		})}
		if _, err := cl.Get(ctx, "https://h.example/", ""); !errors.Is(err, context.Canceled) || cl.Requests.Load() != 1 {
			t.Errorf("%s: %v after %d requests", name, err, cl.Requests.Load())
		}
	}
}

// Files that are not entries do not count, an entry without a readable address
// is counted as unreadable, and sources with equally many responses are in
// alphabetical order.
func TestInspectOddFiles(t *testing.T) {
	dir := t.TempDir()
	c := New(dir, false)
	for i, u := range []string{"https://b.example/1", "https://a.example/1", "https://c.example/1", "https://c.example/2", "%zz"} {
		c.store(strings.Repeat(string(rune('a'+i)), 64), u, 200, []byte("{}"))
	}
	os.WriteFile(filepath.Join(dir, "aa", "half.tmp"), []byte("x"), 0o644)
	st, err := InspectCache(dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var hosts []string
	for _, h := range st.Hosts {
		hosts = append(hosts, h.Host)
	}
	if got := strings.Join(hosts, " "); got != "c.example a.example b.example" || st.Responses != 4 || st.Unreadable != 1 {
		t.Errorf("sources %s, %+v", got, st)
	}
	if _, err := InspectCache(filepath.Join(dir, "none"), time.Now()); !os.IsNotExist(err) {
		t.Errorf("no such directory: %v", err)
	}
}
