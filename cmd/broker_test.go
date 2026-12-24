package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func startTestRequest(t *testing.T, check func(context.Context, account, func() error) error, who account) (net.Conn, <-chan error) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close() })
	if err := client.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- serve(t.Context(), server, check) }()
	var header [5]byte
	binary.BigEndian.PutUint32(header[:4], who.uid)
	header[4] = byte(len(who.name))
	if _, err := client.Write(header[:]); err != nil {
		t.Fatal(err)
	}
	if who.uid != 0 && len(who.name) != 0 {
		if _, err := io.WriteString(client, who.name); err != nil {
			t.Fatal(err)
		}
	}
	return client, result
}

func TestOnlyVerifiedRequestGetsApproval(t *testing.T) {
	normal := account{uid: 1000, name: "desktop-user"}
	for _, tt := range []struct {
		name string
		who  account
		err  error
		want []byte // what the PAM module receives; 1 is approval
	}{
		{name: "verified", who: normal, want: []byte{replyAsking, replyApproved}},
		{name: "signature rejected", who: normal, err: errors.New("invalid signature"), want: []byte{replyAsking}},
		{name: "root is refused", who: account{name: "root"}, want: []byte{}},
		{name: "invalid account name is refused", who: account{uid: 1000, name: "../desktop-user"}, want: []byte{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client, result := startTestRequest(t, func(_ context.Context, who account, asking func() error) error {
				if who != normal {
					t.Errorf("verifier received unexpected account %+v", who)
				}
				if err := asking(); err != nil {
					return err
				}
				return tt.err
			}, tt.who)
			got, err := io.ReadAll(client)
			if err != nil {
				t.Fatal(err)
			}
			if err := <-result; !bytes.Equal(got, tt.want) || (err == nil) != bytes.Contains(tt.want, []byte{replyApproved}) {
				t.Fatalf("received %v (%v), want %v", got, err, tt.want)
			}
		})
	}
}

// Only Flux's helper serving this user's sudo may suppress the desktop prompt's
// phone request.
func TestSudoApprovalInFlight(t *testing.T) {
	process := func(exe, env string) string {
		t.Helper()
		proc := t.TempDir()
		dir := filepath.Join(proc, "42")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(exe, filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "environ"), []byte(env), 0o600); err != nil {
			t.Fatal(err)
		}
		return proc
	}
	const env = "PAM_SERVICE=sudo\x00PAM_USER=desktop-user\x00"
	for _, tt := range []struct {
		name, exe, env string
		want           bool
	}{
		{"pending sudo", fluxHelper, env, true},
		{"helper replaced by upgrade", fluxHelper + " (deleted)", env, true},
		{"another user", fluxHelper, "PAM_SERVICE=sudo\x00PAM_USER=desktop-user2\x00", false},
		{"not sudo", fluxHelper, "PAM_SERVICE=polkit-1\x00PAM_USER=desktop-user\x00", false},
		{"another program", "/usr/bin/sleep", env, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := sudoApproving(process(tt.exe, tt.env), "desktop-user"); got != tt.want {
				t.Fatalf("sudoApproving = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestClosingDialogPreventsLateSuccess(t *testing.T) {
	started := make(chan struct{})
	client, result := startTestRequest(t, func(ctx context.Context, _ account, _ func() error) error {
		close(started)
		<-ctx.Done()
		// Deliberately report success after cancellation to simulate a race.
		return nil
	}, account{uid: 1000, name: "desktop-user"})
	<-started
	client.Close()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("late approval was not cancelled: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("closing the GUI connection did not cancel verification")
	}
}
