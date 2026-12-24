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
	sudoMarker   = "# flux-iphone-sidecar: alert a disconnected iPhone before Flux asks it."
	sudoRule     = "auth [default=ignore] pam_exec.so type=auth quiet quiet_log stdout seteuid /usr/lib/flux-iphone-sidecar/sudo-hook"
	polkitMarker = "# flux-iphone-sidecar: approve with the iPhone."
	polkitRule   = "-auth sufficient pam_flux_iphone.so"
	copyMarker   = "# flux-iphone-sidecar: copy of the vendor polkit-1 configuration."
)

var (
	errNoFluxSudo  = errors.New("Flux sudo approval is not set up; run `sudo flux-cli approve setup`, then `sudo flux-iphone-sidecar enable`")
	errStockPolkit = errors.New("Flux already handles Polkit on this system")
)

type pamPaths struct{ etc, vendor, backups string }

var systemPAM = pamPaths{"/etc/pam.d", "/usr/lib/pam.d", "/var/lib/flux-iphone-sidecar"}

func isAuthRule(line string) bool {
	f := strings.Fields(line)
	return len(f) > 1 && (f[0] == "auth" || f[0] == "-auth")
}

// without removes exactly the lines this package adds.
func without(config []byte, ours ...string) []string {
	return slices.DeleteFunc(strings.SplitAfter(string(config), "\n"), func(line string) bool {
		return slices.Contains(ours, strings.TrimSuffix(line, "\n"))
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
	lines := without(config, sudoMarker, sudoRule)
	at := slices.IndexFunc(lines, func(l string) bool {
		return isAuthRule(l) && slices.Contains(strings.Fields(l), fluxHelper)
	})
	if at < 0 {
		return nil, errNoFluxSudo
	}
	return insert(lines, at, sudoMarker, sudoRule), nil
}

// addPolkit puts the phone ahead of the other authentication rules.
func addPolkit(config []byte) ([]byte, error) {
	lines := without(config, polkitMarker, polkitRule)
	at := -1
	for i, l := range lines {
		if !isAuthRule(l) {
			continue
		}
		if slices.Contains(strings.Fields(l), fluxHelper) {
			return nil, errStockPolkit
		}
		if at < 0 {
			at = i
		}
	}
	if at < 0 {
		return nil, errors.New("polkit-1 has no auth rule to precede")
	}
	return insert(lines, at, polkitMarker, polkitRule), nil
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
	for name, ours := range map[string][]string{"sudo": {sudoMarker, sudoRule}, "polkit-1": {polkitMarker, polkitRule}} {
		path := filepath.Join(p.etc, name)
		old, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		data := []byte(strings.Join(without(old, ours...), ""))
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
