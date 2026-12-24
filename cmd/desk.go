// The phone step comes first in both PAM stacks, so it keeps the computer's own
// fingerprint reader waiting. It stays out of the way while that reader can
// answer.
package main

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"flux/internal/desktop"
)

const probeLimit = 3 * time.Second

// fingerEnrolled reports whether fprintd has a finger for the user.
func fingerEnrolled(ctx context.Context, name string) bool {
	ctx, cancel := context.WithTimeout(ctx, probeLimit)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/fprintd-list", name)
	cmd.Env = []string{"LANG=C"}
	out, err := cmd.Output()
	return err == nil && listsFinger(string(out))
}

func listsFinger(out string) bool { return strings.Contains(out, "\n - #") }

// atDesk reports whether the request comes from someone who can touch this
// computer: not a remote login, lid open and screen unlocked. It runs as the
// requesting user. An unreadable screen state counts as away.
func atDesk(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, probeLimit)
	defer cancel()
	return !remoteLogin(ctx) && !lidClosed(ctx) && !screenLocked(ctx)
}

func remoteLogin(ctx context.Context) bool {
	id, err := os.ReadFile("/proc/self/sessionid")
	if err != nil {
		return false
	}
	// A process outside any login session has no session to show.
	out, err := exec.CommandContext(ctx, "/usr/bin/loginctl", "show-session",
		strings.TrimSpace(string(id)), "--property=Remote", "--value").Output()
	return err == nil && strings.TrimSpace(string(out)) == "yes"
}

// lidClosed uses the check that already keeps PAM off the fingerprint reader.
func lidClosed(ctx context.Context) bool {
	return exec.CommandContext(ctx, "/usr/bin/omarchy-hw-laptop-closed").Run() == nil
}

func screenLocked(ctx context.Context) bool {
	runtimeDir := "/run/user/" + strconv.Itoa(os.Getuid())
	session, ok := desktop.HyprlandSession(runtimeDir, desktop.SystemProcs{})
	if !ok {
		return true
	}
	// Neither sudo nor the broker passes the session's environment on.
	os.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	desktop.UseSession(session)
	return desktop.Locked(ctx)
}
