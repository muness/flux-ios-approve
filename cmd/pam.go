package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	sudoMarker   = "# flux-ios-approve: alert a disconnected iPhone before Flux asks it."
	sudoRule     = "auth [default=ignore] pam_exec.so type=auth quiet quiet_log stdout seteuid /usr/lib/flux-ios-approve/sudo-hook"
	polkitMarker = "# flux-ios-approve: approve with the iPhone."
	polkitModule = "pam_flux_ios_approve.so"
	copyMarker   = "# flux-ios-approve: copy of the vendor polkit-1 configuration."
)

var (
	errNoFluxSudo     = errors.New("Flux sudo approval is not set up; run `sudo flux-cli approve setup`, then `sudo flux-ios-approve enable`")
	errStockPolkit    = errors.New("Flux already handles Polkit on this system")
	errRequiredFinger = errors.New("polkit-1 requires the fingerprint rather than offering it, which the phone would bypass")
)

type pamPaths struct{ etc, vendor, backups string }

var systemPAM = pamPaths{"/etc/pam.d", "/usr/lib/pam.d", "/var/lib/flux-ios-approve"}

func isAuthRule(line string) bool {
	f := strings.Fields(line)
	return len(f) > 1 && (f[0] == "auth" || f[0] == "-auth")
}

// polkitRule is our line for a stack with skip fingerprint rules after it. A
// password typed beside the phone jumps them, so the reader is not tried again.
func polkitRule(skip int) string {
	control, args := "success=done", ""
	if skip > 0 {
		control, args = fmt.Sprintf("success=done cred_insufficient=%d", skip), fmt.Sprintf(" skip=%d", skip)
	}
	return "-auth [" + control + " abort=die default=ignore] " + polkitModule + args
}

func isFingerprintRule(line string) bool {
	return isAuthRule(line) && (strings.Contains(line, "pam_fprintd") || strings.Contains(line, "omarchy-hw-laptop-closed"))
}

// onlyAlternative reports whether a fingerprint rule is just another way in,
// rather than one that the sign-in also requires.
func onlyAlternative(line string) bool {
	if strings.Contains(line, "pam_fprintd") {
		return slices.Index(strings.Fields(line), "sufficient") == 1
	}
	return strings.Contains(line, "[success=1 default=ignore]")
}

func isPasswordRule(line string) bool {
	f := strings.Fields(line)
	return isAuthRule(line) && len(f) > 2 && f[1] == "include" && f[2] == "system-auth"
}

func sudoLine(line string) bool { return line == sudoMarker || line == sudoRule }

// polkitLine matches any version of our rule, so that upgrades replace it.
func polkitLine(line string) bool {
	return line == polkitMarker || isAuthRule(line) && strings.Contains(line, polkitModule)
}

// without removes the lines this package adds.
func without(config []byte, ours func(string) bool) []string {
	return slices.DeleteFunc(strings.SplitAfter(string(config), "\n"), func(line string) bool {
		return ours(strings.TrimSuffix(line, "\n"))
	})
}

// insert places our two lines before lines[at] and any comment describing it.
func insert(lines []string, at int, marker, rule string) []byte {
	for at > 0 && strings.HasPrefix(lines[at-1], "#") && !strings.HasPrefix(lines[at-1], "#%") {
		at--
	}
	return []byte(strings.Join(slices.Insert(lines, at, marker+"\n", rule+"\n"), ""))
}

// addSudo puts the alert immediately ahead of Flux's approval rule.
func addSudo(config []byte) ([]byte, error) {
	lines := without(config, sudoLine)
	at := slices.IndexFunc(lines, func(l string) bool {
		return isAuthRule(l) && slices.Contains(strings.Fields(l), fluxHelper)
	})
	if at < 0 {
		return nil, errNoFluxSudo
	}
	return insert(lines, at, sudoMarker, sudoRule), nil
}

// addPolkit puts the phone ahead of the fingerprint rules, or of the password
// rules when there are none, leaving a security key to go first.
func addPolkit(config []byte) ([]byte, error) {
	lines := without(config, polkitLine)
	if slices.ContainsFunc(lines, func(l string) bool {
		return isAuthRule(l) && slices.Contains(strings.Fields(l), fluxHelper)
	}) {
		return nil, errStockPolkit
	}
	if slices.ContainsFunc(lines, func(l string) bool { return isFingerprintRule(l) && !onlyAlternative(l) }) {
		return nil, errRequiredFinger
	}
	at := slices.IndexFunc(lines, isFingerprintRule)
	if at < 0 {
		at = slices.IndexFunc(lines, isPasswordRule)
	}
	if at < 0 {
		return nil, errors.New("polkit-1 has no fingerprint or system-auth rule to precede")
	}
	skip := 0
	for _, l := range lines[at:] {
		// Comments and other module types are not part of the auth chain.
		if !isAuthRule(l) {
			continue
		}
		if !isFingerprintRule(l) {
			break
		}
		skip++
	}
	return insert(lines, at, polkitMarker, polkitRule(skip)), nil
}

// replace atomically writes a PAM file, keeping the previous one for recovery.
func (p pamPaths) replace(name string, old, data []byte) error {
	if bytes.Equal(old, data) {
		return nil
	}
	if old != nil {
		if err := os.MkdirAll(p.backups, 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(p.backups, name+".previous"), old, 0o600); err != nil {
			return err
		}
	}
	f, err := os.CreateTemp(p.etc, "."+name+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	err = errors.Join(err, f.Chmod(0o644), f.Sync(), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(p.etc, name))
}

func (p pamPaths) enableSudo() error {
	old, err := os.ReadFile(filepath.Join(p.etc, "sudo"))
	if err != nil {
		return err
	}
	data, err := addSudo(old)
	if err != nil {
		return err
	}
	return p.replace("sudo", old, data)
}

func (p pamPaths) enablePolkit() error {
	old, err := os.ReadFile(filepath.Join(p.etc, "polkit-1"))
	config := old
	if errors.Is(err, os.ErrNotExist) {
		old = nil
		if config, err = os.ReadFile(filepath.Join(p.vendor, "polkit-1")); err != nil {
			return err
		}
		// Kept so that removal recognizes the copy after a polkit update.
		if err := os.MkdirAll(p.backups, 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(p.backups, "polkit-1.vendor"), config, 0o600); err != nil {
			return err
		}
		config = append([]byte(copyMarker+"\n"), config...)
	}
	if err != nil {
		return err
	}
	data, err := addPolkit(config)
	if err != nil {
		return err
	}
	return p.replace("polkit-1", old, data)
}

// unedited reports whether data is the vendor file as it is now or as it was
// when we copied it.
func (p pamPaths) unedited(name string, data []byte) bool {
	for _, path := range []string{filepath.Join(p.vendor, name), filepath.Join(p.backups, name+".vendor")} {
		if original, err := os.ReadFile(path); err == nil && bytes.Equal(data, original) {
			return true
		}
	}
	return false
}

// disable removes our lines. A polkit-1 that we created and nobody edited is
// deleted so the vendor file applies again.
func (p pamPaths) disable() error {
	var errs []error
	for name, ours := range map[string]func(string) bool{"sudo": sudoLine, "polkit-1": polkitLine} {
		path := filepath.Join(p.etc, name)
		old, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		data := []byte(strings.Join(without(old, ours), ""))
		if rest, copied := bytes.CutPrefix(data, []byte(copyMarker+"\n")); copied && p.unedited(name, rest) {
			errs = append(errs, os.Remove(path))
			continue
		}
		errs = append(errs, p.replace(name, old, data))
	}
	return errors.Join(errs...)
}

// enable turns on both integrations; one that cannot apply is reported and
// does not stop the other.
func (p pamPaths) enable(out io.Writer) error {
	var errs []error
	for _, step := range []struct {
		name string
		run  func() error
	}{{"sudo", p.enableSudo}, {"Polkit", p.enablePolkit}} {
		switch err := step.run(); {
		case err == nil:
			fmt.Fprintf(out, "%s: iPhone approval enabled\n", step.name)
		case errors.Is(err, errStockPolkit):
			fmt.Fprintf(out, "%s: %v\n", step.name, err)
		default:
			fmt.Fprintf(out, "%s: not enabled: %v\n", step.name, err)
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
