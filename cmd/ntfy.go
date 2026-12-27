package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type ntfyAlert struct {
	title string
	body  string
	click string
}

var (
	sudoAlert   = ntfyAlert{title: "Flux sudo", body: "Tap to open Flux and approve sudo."}
	testAlert   = ntfyAlert{title: "Flux test", body: "Phone alerts from this computer work."}
	polkitAlert = ntfyAlert{title: "Flux approval", body: "Tap to open Flux and approve the desktop request."}
)

type ntfyConfig struct {
	TopicURL string `json:"topic_url"`
	Token    string `json:"token,omitempty"`
}

func readNtfy(path string) (ntfyConfig, error) {
	var p ntfyConfig
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return p, fmt.Errorf("cannot open ntfy settings at %s", path)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Getuid() {
		return p, errors.New("ntfy settings must be a private file owned by you (mode 0600)")
	}
	if st.Size() > 4096 {
		return p, errors.New("ntfy settings are too large")
	}
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) > 4096 || json.Unmarshal(b, &p) != nil {
		return ntfyConfig{}, errors.New("cannot read ntfy settings as JSON")
	}
	return p, nil
}

// ntfyPath ignores XDG_CONFIG_HOME: the hooks run with a reset environment.
func ntfyPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", errors.New("cannot find your home directory")
	}
	return filepath.Join(home, ".config", "flux", "approval-notify.json"), nil
}

// ensureNtfy returns the settings at path, first creating them with a fresh
// unguessable ntfy.sh topic when there are none. It never overwrites.
func ensureNtfy(path string) (ntfyConfig, error) {
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return readNtfy(path)
	}
	p := ntfyConfig{TopicURL: "https://ntfy.sh/flux-" + strings.ToLower(rand.Text())}
	b, err := json.Marshal(p)
	if err != nil {
		return p, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return p, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return p, err
	}
	_, err = f.Write(append(b, '\n'))
	return p, errors.Join(err, f.Close())
}

func (alert ntfyAlert) notifyPhone(ctx context.Context) error {
	path, err := ntfyPath()
	if err != nil {
		return err
	}
	p, err := readNtfy(path)
	if err != nil {
		return err
	}
	return p.publish(ctx, alert, nil)
}

func (p ntfyConfig) publish(ctx context.Context, alert ntfyAlert, transport http.RoundTripper) error {
	u, err := url.Parse(p.TopicURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		strings.Trim(u.Path, "/") == "" || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("ntfy settings need an HTTPS topic_url without credentials, query, or fragment")
	}
	if strings.ContainsAny(p.Token, " \t\r\n") {
		return errors.New("ntfy access token must not contain whitespace")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(alert.body))
	if err != nil {
		return errors.New("cannot prepare the ntfy notification")
	}
	if p.Token != "" {
		req.Header.Set("Authorization", "Bearer "+p.Token)
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	req.Header.Set("Title", alert.title)
	if alert.click != "" {
		req.Header.Set("Click", alert.click)
	} else {
		req.Header.Set("Click", "shortcuts://run-shortcut?name=Open%20Flux")
	}
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	// A reset during connection setup cannot have delivered the POST. Once
	// the transport has a connection, even a lost response is ambiguous.
	var connected atomic.Bool
	trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected.Store(true) }}
	req = req.WithContext(httptrace.WithClientTrace(ctx, trace))
	res, err := client.Do(req)
	_, standardTransport := transport.(*http.Transport)
	if (transport == nil || standardTransport) && errors.Is(err, syscall.ECONNRESET) && !connected.Load() && ctx.Err() == nil {
		req.Body, _ = req.GetBody() // strings.Reader always supplies a fresh body.
		res, err = client.Do(req)
	}
	if err != nil {
		// The URL holds the topic, which must stay out of logs.
		var failed *url.Error
		if errors.As(err, &failed) {
			err = failed.Err
		}
		return fmt.Errorf("cannot reach the ntfy server: %w", err)
	}
	defer res.Body.Close()
	var result struct {
		Event string `json:"event"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 8192)).Decode(&result) != nil || result.Event != "message" {
		return errors.New("ntfy did not accept the notification")
	}
	return nil
}
