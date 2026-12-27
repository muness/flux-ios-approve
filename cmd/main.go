// flux-ios-approve adds iPhone approval for sudo and desktop prompts to a
// stock Flux installation.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"flux/internal/approve"
)

const (
	socketUnit = "flux-ios-approve.socket"
	usage      = "usage: flux-ios-approve setup|test-alert|status|enable|disable"
)

func main() {
	var err error
	args := os.Args[1:]
	switch {
	case len(args) == 1 && args[0] == "broker":
		broker()
	case len(args) == 2 && args[0] == "request":
		err = request(args[1], os.Stdin)
	case len(args) == 3 && args[0] == "review-alert":
		err = remind(args[1], args[2])
	case len(args) == 2 && args[0] == "notify":
		err = notify(args[1])
	case len(args) == 2 && args[0] == "notify-review":
		err = notifyReview(args[1])
	case len(args) == 1 && args[0] == "setup":
		err = setup(os.Stdout)
	case len(args) == 1 && args[0] == "test-alert":
		err = testAlert.notifyPhone(context.Background())
	case len(args) == 1 && args[0] == "status":
		status(os.Stdout)
	case len(args) == 1 && args[0] == "enable":
		err = enable()
	case len(args) == 1 && args[0] == "disable":
		err = disable()
	default:
		err = errors.New(usage)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "flux-ios-approve:", err)
		if len(args) == 2 && args[0] == "request" {
			os.Exit(requestFailure(err))
		}
		os.Exit(1)
	}
}

func systemctl(args ...string) error {
	cmd := exec.Command("/usr/bin/systemctl", args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

func enable() error {
	if os.Geteuid() != 0 {
		return errors.New("run as root: sudo flux-ios-approve enable")
	}
	// The socket first: the Polkit rule must never point at nothing.
	if err := systemctl("enable", "--now", socketUnit); err != nil {
		return err
	}
	return systemPAM.enable(os.Stdout)
}

func disable() error {
	if os.Geteuid() != 0 {
		return errors.New("run as root: sudo flux-ios-approve disable")
	}
	if err := systemPAM.disable(); err != nil {
		return err
	}
	return systemctl("disable", "--now", socketUnit)
}

// setup gives the current user an ntfy topic to subscribe to on the iPhone.
func setup(out io.Writer) error {
	if os.Geteuid() == 0 {
		return errors.New("run as yourself, without sudo")
	}
	path, err := ntfyPath()
	if err != nil {
		return err
	}
	p, err := ensureNtfy(path)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, `On your iPhone:
  1. In the ntfy app, subscribe to: %s
  2. In Shortcuts, create a shortcut named "Open Flux" that opens Flux.
`, p.TopicURL)
	return nil
}

func status(out io.Writer) {
	has := func(name, rule string) string {
		b, err := os.ReadFile(filepath.Join(systemPAM.etc, name))
		if err == nil && strings.Contains(string(b), rule) {
			return "enabled"
		}
		return "not enabled"
	}
	active := "not listening"
	if exec.Command("/usr/bin/systemctl", "is-active", "--quiet", socketUnit).Run() == nil {
		active = "listening"
	}
	fmt.Fprintf(out, "sudo:   %s\nPolkit: %s, socket %s\n", has("sudo", sudoRule+"\n"), has("polkit-1", polkitModule), active)
	if u := os.Getenv("USER"); os.Geteuid() != 0 && approve.ValidUser(u) {
		_, keyErr := approve.ReadKey(approve.KeyPath(u), 0)
		path, err := ntfyPath()
		if err == nil {
			_, err = readNtfy(path)
		}
		fmt.Fprintf(out, "enrolled iPhone: %v\nalert topic:     %v\n", keyErr == nil, err == nil)
	}
}
