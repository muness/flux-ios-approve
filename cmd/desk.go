// For sudo at this computer Flux opens a desktop dialog, and the phone wait
// runs inside it, beside the fingerprint and password. Elsewhere sudo has no
// dialog, so the wait has to come first.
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

// fluxShowsDialog reports whether Flux asks for this sudo in a dialog: not from
// a remote login, and with a Hyprland session to show it in.
func fluxShowsDialog(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if remoteLogin(ctx) {
		return false
	}
	_, ok := desktop.HyprlandSession("/run/user/"+strconv.Itoa(os.Getuid()), desktop.SystemProcs{})
	return ok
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
