// Package setup installs uci-inform as a systemd timer on a UniFi OS console, from the binary itself:
//
//	uci-inform install              copy the binary to -dir, write the env template if missing,
//	                                install the units and enable the timer
//	uci-inform install -check       exit 0 if installed and enabled, 1 otherwise (changes nothing)
//	uci-inform install -dry-run     print what install would do
//	uci-inform uninstall            stop and remove the units (keeps -dir and its env file)
//
// Install is idempotent: re-running it (e.g. after a firmware update reset /etc/systemd/system)
// only repairs what is missing or different. It never reads the env file, only creates it when missing
// and keeps it mode 600.
package setup

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	binaryName  = "uci-inform"
	serviceName = "uci-inform.service"
	timerName   = "uci-inform.timer"

	// DefaultDir survives firmware updates on UniFi OS (it is on the internal SSD).
	DefaultDir = "/data/uci-inform"
	// DefaultUnitDir is where the units are installed; firmware updates may reset it.
	DefaultUnitDir = "/etc/systemd/system"
)

//go:embed uci-inform.service.tmpl uci-inform.timer env.example
var files embed.FS

// ErrUsage is returned (wrapped) for invalid arguments; the usage has been printed.
var ErrUsage = errors.New("usage")

// ErrNotInstalled is returned by -check when anything is missing or different.
var ErrNotInstalled = errors.New("not installed")

// Systemctl runs systemctl with args.
type Systemctl func(ctx context.Context, args ...string) error

// Options configures Install and Uninstall. Tests point the directories at a temp dir and fake Systemctl.
type Options struct {
	Dir       string    // Where the binary and env file live.
	UnitDir   string    // Where the systemd units are installed.
	Exe       string    // The binary to install (normally the running one).
	Systemctl Systemctl // Runs systemctl.
	DryRun    bool      // Only print what would change.
	Out       io.Writer // Progress messages.
}

// Run is the CLI entry point for "install" and "uninstall" with their flags.
func Run(ctx context.Context, cmd string, args []string, out io.Writer) error {
	fset := flag.NewFlagSet("uci-inform "+cmd, flag.ContinueOnError)
	fset.SetOutput(out)
	dir := fset.String("dir", DefaultDir, "install directory (binary and env file)")
	check := fset.Bool("check", false, "install: only report whether everything is installed and enabled")
	dryRun := fset.Bool("dry-run", false, "print what would change, change nothing")
	fset.Usage = func() {
		fmt.Fprintf(out, "Usage: uci-inform install [-dir %s] [-check] [-dry-run]\n       uci-inform uninstall [-dry-run]\n\n", DefaultDir)
		fset.PrintDefaults()
	}
	if err := fset.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return fmt.Errorf("%w: %v", ErrUsage, err)
	}
	if fset.NArg() > 0 || (*check && cmd != "install") {
		fset.Usage()
		return fmt.Errorf("%w: unexpected arguments", ErrUsage)
	}
	if !filepath.IsAbs(*dir) {
		return fmt.Errorf("%w: -dir must be an absolute path", ErrUsage)
	}

	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return fmt.Errorf("locating the running binary: %w", err)
	}
	opt := Options{Dir: filepath.Clean(*dir), UnitDir: DefaultUnitDir, Exe: exe, Systemctl: systemctl, DryRun: *dryRun, Out: out}

	if *check {
		ok, err := Check(ctx, opt)
		if err != nil {
			return err
		}
		if !ok {
			fmt.Fprintln(out, "not installed (or out of date): run uci-inform install")
			return ErrNotInstalled
		}
		fmt.Fprintln(out, "installed and enabled")
		return nil
	}
	if !opt.DryRun && os.Geteuid() != 0 {
		return errors.New("must run as root (it writes to " + opt.UnitDir + ")")
	}
	if cmd == "uninstall" {
		return Uninstall(ctx, opt)
	}
	return Install(ctx, opt)
}

func systemctl(ctx context.Context, args ...string) error {
	out, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return nil
}

// units renders the unit files for dir.
func units(dir string) (map[string][]byte, error) {
	// A plain replacement: text/template would pull in reflection and grow the binary by ~2 MB.
	tmpl, err := files.ReadFile(serviceName + ".tmpl")
	if err != nil {
		return nil, err
	}
	svc := bytes.ReplaceAll(tmpl, []byte("{{.Dir}}"), []byte(dir))
	timer, err := files.ReadFile(timerName)
	if err != nil {
		return nil, err
	}
	return map[string][]byte{serviceName: svc, timerName: timer}, nil
}

// log numbers and prints the steps of an install or uninstall, so the output says exactly which files
// were created or changed and which commands ran.
type log struct {
	out io.Writer
	dry bool
	n   int
}

// step prints "N. what: result". In a dry run the result reads "would ...".
func (l *log) step(what, result string) {
	l.n++
	switch {
	case !l.dry, strings.HasPrefix(result, "unchanged"), strings.HasPrefix(result, "exists, mode 600"):
	case result == "done":
		result = "would run"
	default:
		result = "would be " + result
	}
	fmt.Fprintf(l.out, "%d. %s: %s\n", l.n, what, result)
}

// fileState reports how dst compares with want: "created" (missing), "updated" (different) or "unchanged".
func fileState(dst string, want []byte) (string, error) {
	have, err := os.ReadFile(dst)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "created", nil
	case err != nil:
		return "", err
	case bytes.Equal(have, want):
		return "unchanged", nil
	}
	return "updated", nil
}

// Install installs or repairs everything and logs each step. It enables the timer unless it just
// created the env template, which must be edited first.
func Install(ctx context.Context, opt Options) error {
	l := &log{out: opt.Out, dry: opt.DryRun}
	mode := ""
	if opt.DryRun {
		mode = " (dry run: nothing is changed)"
	}
	fmt.Fprintf(opt.Out, "uci-inform install: dir %s, units %s%s\n", opt.Dir, opt.UnitDir, mode)

	if !opt.DryRun {
		if err := os.MkdirAll(opt.Dir, 0o755); err != nil {
			return err
		}
		// The service runs as a dynamic user: it must be able to traverse the directory.
		if err := os.Chmod(opt.Dir, 0o755); err != nil {
			return err
		}
	}

	// Binary.
	bin := filepath.Join(opt.Dir, binaryName)
	if filepath.Clean(opt.Exe) == bin {
		l.step("binary "+bin, "unchanged (running the installed binary)")
	} else {
		exe, err := os.ReadFile(opt.Exe)
		if err != nil {
			return err
		}
		state, err := fileState(bin, exe)
		if err != nil {
			return err
		}
		if state != "unchanged" && !opt.DryRun {
			if err := writeFile(bin, exe, 0o755); err != nil {
				return err
			}
		}
		if state != "unchanged" {
			state += " from " + opt.Exe
		}
		l.step("binary "+bin, state)
	}

	// Env file: created from the template when missing, otherwise never read, only kept mode 600.
	envPath := filepath.Join(opt.Dir, "env")
	newEnv := false
	switch fi, err := os.Stat(envPath); {
	case errors.Is(err, fs.ErrNotExist):
		newEnv = true
		if !opt.DryRun {
			tmpl, err := files.ReadFile("env.example")
			if err != nil {
				return err
			}
			if err := writeFile(envPath, tmpl, 0o600); err != nil {
				return err
			}
		}
		l.step("env "+envPath, "created from the template, mode 600")
	case err != nil:
		return err
	case fi.Mode().Perm() != 0o600:
		if !opt.DryRun {
			if err := os.Chmod(envPath, 0o600); err != nil {
				return err
			}
		}
		l.step("env "+envPath, fmt.Sprintf("exists, mode changed %o -> 600 (contents not read)", fi.Mode().Perm()))
	default:
		l.step("env "+envPath, "exists, mode 600 (contents not read)")
	}

	// Units.
	want, err := units(opt.Dir)
	if err != nil {
		return err
	}
	changed := false
	for _, name := range []string{serviceName, timerName} {
		path := filepath.Join(opt.UnitDir, name)
		state, err := fileState(path, want[name])
		if err != nil {
			return err
		}
		if state != "unchanged" {
			changed = true
			if !opt.DryRun {
				if err := writeFile(path, want[name], 0o644); err != nil {
					return err
				}
			}
		}
		l.step("unit "+path, state)
	}
	if changed {
		if !opt.DryRun {
			if err := opt.Systemctl(ctx, "daemon-reload"); err != nil {
				return err
			}
		}
		l.step("systemctl daemon-reload", "done")
	}

	if newEnv {
		fmt.Fprintf(opt.Out, "next: edit %s (UCI_MAC, UCI_AUTHKEY, MQTT_*), then run uci-inform install again to enable the timer\n", envPath)
		return nil
	}
	if !opt.DryRun {
		if err := opt.Systemctl(ctx, "enable", "--now", timerName); err != nil {
			return err
		}
	}
	l.step("systemctl enable --now "+timerName, "done")
	if !opt.DryRun {
		fmt.Fprintf(opt.Out, "installed: %s runs every 10 minutes (systemctl list-timers %s, journalctl -u %s)\n", serviceName, timerName, serviceName)
	}
	return nil
}

// Uninstall stops and removes the units and logs each step. The install directory and its env file
// are kept.
func Uninstall(ctx context.Context, opt Options) error {
	l := &log{out: opt.Out, dry: opt.DryRun}
	mode := ""
	if opt.DryRun {
		mode = " (dry run: nothing is changed)"
	}
	fmt.Fprintf(opt.Out, "uci-inform uninstall: units %s%s\n", opt.UnitDir, mode)

	// Units that are not loaded make these fail; that is fine when uninstalling.
	for _, args := range [][]string{{"disable", "--now", timerName}, {"stop", serviceName}} {
		result := "done"
		if !opt.DryRun {
			if err := opt.Systemctl(ctx, args...); err != nil {
				result = "skipped (not loaded)"
			}
		}
		l.step("systemctl "+strings.Join(args, " "), result)
	}
	for _, name := range []string{serviceName, timerName} {
		path := filepath.Join(opt.UnitDir, name)
		if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
			l.step("unit "+path, "unchanged (not installed)")
			continue
		}
		if !opt.DryRun {
			if err := os.Remove(path); err != nil {
				return err
			}
		}
		l.step("unit "+path, "removed")
	}
	if !opt.DryRun {
		if err := opt.Systemctl(ctx, "daemon-reload"); err != nil {
			return err
		}
	}
	l.step("systemctl daemon-reload", "done")
	fmt.Fprintf(opt.Out, "kept %s (binary and env file)\n", opt.Dir)
	return nil
}

// Check reports whether the binary and units are current and the timer is enabled and active.
func Check(ctx context.Context, opt Options) (bool, error) {
	if same, err := sameContent(opt.Exe, filepath.Join(opt.Dir, binaryName)); err != nil || !same {
		return false, err
	}
	if _, err := os.Stat(filepath.Join(opt.Dir, "env")); err != nil {
		return false, nil
	}
	want, err := units(opt.Dir)
	if err != nil {
		return false, err
	}
	for name, content := range want {
		have, err := os.ReadFile(filepath.Join(opt.UnitDir, name))
		if err != nil || !bytes.Equal(have, content) {
			return false, nil
		}
	}
	if opt.Systemctl(ctx, "is-enabled", "--quiet", timerName) != nil || opt.Systemctl(ctx, "is-active", "--quiet", timerName) != nil {
		return false, nil
	}
	return true, nil
}

// sameContent reports whether dst exists with the same bytes as src (or is src itself).
func sameContent(src, dst string) (bool, error) {
	if filepath.Clean(src) == filepath.Clean(dst) {
		return true, nil
	}
	b, err := os.ReadFile(dst)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	a, err := os.ReadFile(src)
	if err != nil {
		return false, err
	}
	return bytes.Equal(a, b), nil
}

// writeFile replaces path atomically: a running binary or a half-written unit is never seen.
func writeFile(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // No-op after the rename.
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
