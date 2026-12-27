package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"flux/internal/ipc"
)

type phoneState struct {
	ID        string   `json:"id"`
	App       string   `json:"app"`
	Paired    bool     `json:"paired"`
	Online    bool     `json:"online"`
	Addresses []string `json:"addresses"`
}

type phoneFixture struct {
	initial []phoneState
	current []phoneState
}

func (p phoneFixture) Call(_ context.Context, method string, _ json.RawMessage) (any, error) {
	if method != "state" {
		return nil, fmt.Errorf("unexpected method: %s", method)
	}
	return map[string]any{"devices": p.initial}, nil
}

func (p phoneFixture) Subscribe(send func(string, any)) func() {
	send("state", map[string]any{"devices": p.current})
	return func() {}
}

func TestWakeResetBeforeAndAfterDelivery(t *testing.T) {
	for _, before := range []bool{true, false} {
		var attempts, posts atomic.Int32
		transport := &http.Transport{
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				if attempts.Add(1) == 1 && before {
					return nil, syscall.ECONNRESET
				}
				client, server := net.Pipe()
				go func() {
					defer server.Close()
					req, err := http.ReadRequest(bufio.NewReader(server))
					if err != nil {
						return
					}
					defer req.Body.Close()
					body, err := io.ReadAll(req.Body)
					if err != nil || string(body) != testAlert.body {
						return
					}
					posts.Add(1)
					if before {
						io.WriteString(server, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"event\":\"message\"}")
					}
				}()
				if !before {
					return resetAfterWrite{client}, nil
				}
				return client, nil
			},
		}
		p := ntfyConfig{TopicURL: "https://ntfy.example/test"}
		err := p.publish(t.Context(), testAlert, transport)
		transport.CloseIdleConnections()
		if (err == nil) != before || posts.Load() != 1 || attempts.Load() != map[bool]int32{true: 2, false: 1}[before] {
			t.Fatalf("before=%t: attempts=%d posts=%d error=%v", before, attempts.Load(), posts.Load(), err)
		}
	}
}

type resetAfterWrite struct{ net.Conn }

func (c resetAfterWrite) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err == io.EOF {
		return n, syscall.ECONNRESET
	}
	return n, err
}

func TestWaitForEnrolledPhone(t *testing.T) {
	offline := phoneState{ID: "enrolled", App: "ios", Paired: true}
	online := offline
	online.Online = true
	other := online
	other.ID = "other"
	withoutIdentity := offline
	withoutIdentity.App = ""
	android := offline
	android.App = "android"
	for _, tt := range []struct {
		name       string
		initial    []phoneState
		current    []phoneState
		notifyErr  error
		request    bool
		quiet      time.Duration
		wantAlerts int
		wantError  string
	}{
		{name: "connects in the quiet period", initial: []phoneState{offline}, current: []phoneState{online}, quiet: 100 * time.Millisecond},
		{name: "still away after the quiet period", initial: []phoneState{offline}, current: []phoneState{offline}, quiet: 20 * time.Millisecond, wantAlerts: 1, wantError: "did not connect in time"},
		{name: "already online", initial: []phoneState{online}},
		{name: "live phone never calls ntfy even if provider is down", initial: []phoneState{online}, notifyErr: errors.New("ntfy unavailable")},
		{name: "reconnects before subscribe", initial: []phoneState{offline}, current: []phoneState{online}, wantAlerts: 1},
		{name: "stock daemon starts before iPhone connects", initial: []phoneState{withoutIdentity}, current: []phoneState{online}, wantAlerts: 1},
		{name: "known Android device does not trigger wake", initial: []phoneState{android}, wantError: "not a paired iPhone"},
		{name: "wrong iPhone reconnects", initial: []phoneState{offline}, current: []phoneState{offline, other}, wantAlerts: 1, wantError: "did not connect in time"},
		{name: "unpaired while waiting", initial: []phoneState{offline}, current: []phoneState{other}, wantAlerts: 1, wantError: "not a paired iPhone"},
		{name: "not enrolled in this daemon", initial: []phoneState{other}, wantError: "not a paired iPhone"},
		{name: "provider rejects alert", initial: []phoneState{offline}, notifyErr: errors.New("ntfy unavailable"), wantAlerts: 1, wantError: "ntfy unavailable"},
		{name: "service reconnects despite failed wake", request: true, initial: []phoneState{offline}, current: []phoneState{online}, notifyErr: errors.New("ntfy unavailable"), wantAlerts: 1},
		{name: "unreachable service never approves", request: true, initial: []phoneState{offline}, current: []phoneState{offline}, notifyErr: errors.New("ntfy unavailable"), wantAlerts: 1, wantError: "did not connect in time"},
		{name: "connected service skips push", request: true, initial: []phoneState{online}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "s")
			ln, err := net.Listen("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { ln.Close() })
			go func() { _ = ipc.Serve(t.Context(), ln, phoneFixture{tt.initial, tt.current}) }()
			c, err := ipc.Dial(path)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
			defer cancel()
			alerts := 0
			err = waitForPhone(ctx, c, "enrolled", io.Discard, tt.quiet, tt.request, func(context.Context) error {
				alerts++
				return tt.notifyErr
			})
			if tt.wantError == "" && err != nil || tt.wantError != "" && (err == nil || !strings.Contains(err.Error(), tt.wantError)) {
				t.Errorf("preflight error = %v, want %q", err, tt.wantError)
			}
			if alerts != tt.wantAlerts {
				t.Errorf("sent %d alerts, want %d", alerts, tt.wantAlerts)
			}
		})
	}
}

// remoteDevice is reachable only through its extra address, and only from the
// second attempt: the first comes before Flux is open on it.
type remoteDevice struct {
	mu    sync.Mutex
	send  func(string, any)
	dials int
}

func (d *remoteDevice) state(online bool) map[string]any {
	return map[string]any{"devices": []phoneState{{ID: "enrolled", App: "ios", Paired: true, Online: online, Addresses: []string{"ipad-mini"}}}}
}

func (d *remoteDevice) Call(_ context.Context, method string, raw json.RawMessage) (any, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch method {
	case "state":
		return d.state(false), nil
	case "pair.address":
		var p struct {
			Address string `json:"address"`
		}
		if err := json.Unmarshal(raw, &p); err != nil || p.Address != "ipad-mini" {
			return nil, fmt.Errorf("unreachable address: %s", raw)
		}
		if d.dials++; d.dials < 2 {
			return nil, errors.New("Flux is not open yet")
		}
		d.send("state", d.state(true))
		return map[string]any{}, nil
	}
	return nil, fmt.Errorf("unexpected method: %s", method)
}

func (d *remoteDevice) Subscribe(send func(string, any)) func() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.send = send
	send("state", d.state(false))
	return func() {}
}

func TestDialsExtraAddressUntilTheDeviceConnects(t *testing.T) {
	defer func(every time.Duration) { dialEvery = every }(dialEvery)
	dialEvery = 10 * time.Millisecond
	path := filepath.Join(t.TempDir(), "s")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = ipc.Serve(t.Context(), ln, &remoteDevice{}) }()
	c, err := ipc.Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := waitForPhone(ctx, c, "enrolled", io.Discard, 0, false, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
}

func TestNtfyPublishesTappableAlert(t *testing.T) {
	for _, tt := range []struct {
		name      string
		token     string
		polkit    bool
		status    int
		body      string
		wantError bool
	}{
		{name: "anonymous", status: http.StatusOK, body: `{"event":"message","topic":"test-sudo"}`},
		{name: "authenticated", token: "tk_test", status: http.StatusOK, body: `{"event":"message","topic":"test-sudo"}`},
		{name: "polkit", polkit: true, token: "tk_test", status: http.StatusOK, body: `{"event":"message","topic":"test-sudo"}`},
		{name: "rejected", status: http.StatusForbidden, body: `{"error":"forbidden"}`, wantError: true},
		{name: "sign-in page instead of ntfy", status: http.StatusOK, body: `<html>Sign in</html>`, wantError: true},
		{name: "redirect", token: "tk_test", status: http.StatusTemporaryRedirect, wantError: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			alert := sudoAlert
			wantTitle, wantBody := "Flux sudo", "Tap to open Flux and approve sudo."
			if tt.polkit {
				alert = polkitAlert
				wantTitle, wantBody = "Flux approval", "Tap to open Flux and approve the desktop request."
			}
			wantAuth := ""
			if tt.token != "" {
				wantAuth = "Bearer " + tt.token
			}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/test-sudo":
				case "/redirected":
					t.Error("publish followed a redirect")
					w.WriteHeader(http.StatusForbidden)
					return
				default:
					t.Errorf("unexpected topic path %q", r.URL.Path)
				}
				if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.Header.Get("Authorization") != wantAuth {
					t.Error("publish must POST with authentication only when a token is configured")
				}
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != wantBody || r.Header.Get("Title") != wantTitle || r.Header.Get("Click") != "shortcuts://run-shortcut?name=Open%20Flux" {
					t.Errorf("unexpected alert: title %q, body %q, click %q (read error: %v)", r.Header.Get("Title"), body, r.Header.Get("Click"), err)
				}
				if tt.status == http.StatusTemporaryRedirect {
					http.Redirect(w, r, "/redirected", tt.status)
					return
				}
				w.WriteHeader(tt.status)
				fmt.Fprint(w, tt.body)
			}))
			defer srv.Close()
			p := ntfyConfig{TopicURL: srv.URL + "/test-sudo", Token: tt.token}
			err := p.publish(t.Context(), alert, srv.Client().Transport)
			if (err != nil) != tt.wantError {
				t.Errorf("publish returned %v; want error: %v", err, tt.wantError)
			}
		})
	}
}

func TestNtfyRejectsPlaintextBeforeSending(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("publish contacted a plaintext endpoint")
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	p := ntfyConfig{TopicURL: srv.URL + "/private-sudo", Token: "tk_test"}
	if err := p.publish(t.Context(), sudoAlert, nil); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("publish over HTTP returned %v", err)
	}
}

func TestNtfyRejectsPublicSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approval-notify.json")
	data, err := json.Marshal(ntfyConfig{TopicURL: "https://ntfy.example/private-sudo", Token: "tk_test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readNtfy(path); err == nil || !strings.Contains(err.Error(), "private file") {
		t.Fatalf("reading public ntfy settings returned %v", err)
	}
}
