package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

const (
	fluxSudo = "#%PAM-1.0\n" +
		"# Flux: approve with the phone fingerprint.\n" +
		"auth sufficient pam_exec.so quiet stdout /usr/lib/flux/flux-approve desktop\n" +
		"auth include system-auth\n"
	stockPolkit = "#%PAM-1.0\nauth include system-auth\naccount include system-auth\n"
)

func testPAM(t *testing.T, files map[string]string) pamPaths {
	t.Helper()
	root := t.TempDir()
	p := pamPaths{filepath.Join(root, "etc"), filepath.Join(root, "vendor"), filepath.Join(root, "backups")}
	for _, dir := range []string{p.etc, p.vendor} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func expect(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("%s:\n%s\nwant:\n%s", filepath.Base(path), got, want)
	}
}

func TestEnableTwiceThenDisableRestoresExactly(t *testing.T) {
	p := testPAM(t, map[string]string{"etc/sudo": fluxSudo, "etc/polkit-1": stockPolkit})
	for range 2 {
		if err := p.enable(io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	expect(t, filepath.Join(p.etc, "sudo"), "#%PAM-1.0\n"+sudoMarker+"\n"+sudoRule+"\n"+fluxSudo[len("#%PAM-1.0\n"):])
	expect(t, filepath.Join(p.etc, "polkit-1"), "#%PAM-1.0\n"+polkitMarker+"\n"+polkitRule+"\nauth include system-auth\naccount include system-auth\n")
	if err := p.disable(); err != nil {
		t.Fatal(err)
	}
	expect(t, filepath.Join(p.etc, "sudo"), fluxSudo)
	expect(t, filepath.Join(p.etc, "polkit-1"), stockPolkit)
}

// Re-running `flux-cli approve setup` can leave Flux's rule above the alert,
// where the alert would only run after the approval had already failed.
func TestEnableMovesTheAlertBackAheadOfFlux(t *testing.T) {
	wrong := "auth sufficient pam_exec.so /usr/lib/flux/flux-approve desktop\n" + sudoMarker + "\n" + sudoRule + "\n"
	got, err := addSudo([]byte(wrong))
	if err != nil {
		t.Fatal(err)
	}
	if want := sudoMarker + "\n" + sudoRule + "\nauth sufficient pam_exec.so /usr/lib/flux/flux-approve desktop\n"; string(got) != want {
		t.Fatalf("got:\n%s", got)
	}
}

func TestMissingFluxSudoStillEnablesPolkit(t *testing.T) {
	plain := "auth include system-auth\n"
	p := testPAM(t, map[string]string{"etc/sudo": plain, "etc/polkit-1": stockPolkit})
	if err := p.enable(io.Discard); !errors.Is(err, errNoFluxSudo) {
		t.Fatal(err)
	}
	expect(t, filepath.Join(p.etc, "sudo"), plain)
	expect(t, filepath.Join(p.etc, "polkit-1"), "#%PAM-1.0\n"+polkitMarker+"\n"+polkitRule+"\nauth include system-auth\naccount include system-auth\n")
}

func TestVendorOnlyPolkit(t *testing.T) {
	for _, edited := range []bool{false, true} {
		p := testPAM(t, map[string]string{"vendor/polkit-1": stockPolkit})
		path := filepath.Join(p.etc, "polkit-1")
		if err := p.enablePolkit(); err != nil {
			t.Fatal(err)
		}
		// A polkit update while installed must not strand the old copy.
		if err := os.WriteFile(filepath.Join(p.vendor, "polkit-1"), []byte("auth include other\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if edited {
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, append(b, "session required pam_env.so\n"...), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := p.disable(); err != nil {
			t.Fatal(err)
		}
		if edited {
			// An administrator's changes survive uninstalling.
			expect(t, path, copyMarker+"\n"+stockPolkit+"session required pam_env.so\n")
		} else if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("the unedited vendor copy was left behind")
		}
	}
}

func TestStockFluxPolkitIsLeftAlone(t *testing.T) {
	stock := "auth sufficient pam_exec.so /usr/lib/flux/flux-approve\n" + stockPolkit
	p := testPAM(t, map[string]string{"etc/polkit-1": stock})
	if err := p.enablePolkit(); !errors.Is(err, errStockPolkit) {
		t.Fatal(err)
	}
	expect(t, filepath.Join(p.etc, "polkit-1"), stock)
}
