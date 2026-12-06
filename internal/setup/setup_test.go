package setup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeSystemctl struct {
	calls []string
	fail  string // Fail calls starting with this.
	off   bool   // is-enabled / is-active report false.
}

func (f *fakeSystemctl) run(_ context.Context, args ...string) error {
	call := strings.Join(args, " ")
	f.calls = append(f.calls, call)
	if f.fail != "" && strings.HasPrefix(call, f.fail) {
		return errors.New("boom")
	}
	if f.off && (strings.HasPrefix(call, "is-enabled") || strings.HasPrefix(call, "is-active")) {
		return errors.New("inactive")
	}
	return nil
}

func setup(t *testing.T) (Options, *fakeSystemctl, *bytes.Buffer) {
	t.Helper()
	root := t.TempDir()
	exe := filepath.Join(root, "build", "uci-inform")
	if err := os.MkdirAll(filepath.Dir(exe), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, []byte("binary v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	unitDir := filepath.Join(root, "units")
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sc := &fakeSystemctl{}
	out := &bytes.Buffer{}
	return Options{Dir: filepath.Join(root, "data", "uci-inform"), UnitDir: unitDir, Exe: exe, Systemctl: sc.run, Out: out}, sc, out
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func TestInstallFresh(t *testing.T) {
	opt, sc, out := setup(t)
	if err := Install(context.Background(), opt); err != nil {
		t.Fatal(err)
	}
	if got := read(t, filepath.Join(opt.Dir, "uci-inform")); got != "binary v1" || mode(t, filepath.Join(opt.Dir, "uci-inform")) != 0o755 {
		t.Errorf("binary = %q", got)
	}
	env := filepath.Join(opt.Dir, "env")
	if !strings.Contains(read(t, env), "UCI_AUTHKEY=") || mode(t, env) != 0o600 {
		t.Errorf("env template not written as 600")
	}
	svc := read(t, filepath.Join(opt.UnitDir, "uci-inform.service"))
	if !strings.Contains(svc, "ExecStart="+opt.Dir+"/uci-inform ") || !strings.Contains(svc, "EnvironmentFile="+opt.Dir+"/env") || strings.Contains(svc, "{{") {
		t.Errorf("service not rendered for %s:\n%s", opt.Dir, svc)
	}
	if !strings.Contains(read(t, filepath.Join(opt.UnitDir, "uci-inform.timer")), "OnUnitActiveSec=10min") {
		t.Error("timer not written")
	}
	for _, want := range []string{
		"1. binary " + filepath.Join(opt.Dir, "uci-inform") + ": created from " + opt.Exe,
		"2. env " + env + ": created from the template, mode 600",
		"3. unit " + filepath.Join(opt.UnitDir, "uci-inform.service") + ": created",
		"4. unit " + filepath.Join(opt.UnitDir, "uci-inform.timer") + ": created",
		"5. systemctl daemon-reload: done",
	} {
		if !strings.Contains(out.String(), want+"\n") {
			t.Errorf("log lacks %q:\n%s", want, out)
		}
	}
	// The env is a placeholder: the timer must not be enabled yet.
	if strings.Join(sc.calls, ";") != "daemon-reload" || !strings.Contains(out.String(), "then run uci-inform install again") {
		t.Errorf("calls %v, out:\n%s", sc.calls, out)
	}
}

func TestInstallIdempotent(t *testing.T) {
	opt, sc, out := setup(t)
	ctx := context.Background()
	if err := Install(ctx, opt); err != nil {
		t.Fatal(err)
	}
	// The user fills the env file in; install must not read or replace it.
	env := filepath.Join(opt.Dir, "env")
	if err := os.WriteFile(env, []byte("SECRET=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(env, 0o644); err != nil { // WriteFile keeps an existing file's mode.
		t.Fatal(err)
	}
	sc.calls = nil
	if err := Install(ctx, opt); err != nil {
		t.Fatal(err)
	}
	if read(t, env) != "SECRET=1\n" || mode(t, env) != 0o600 {
		t.Errorf("env changed or not chmod 600")
	}
	for _, want := range []string{
		": unchanged\n",
		"env " + env + ": exists, mode changed 644 -> 600 (contents not read)",
		"systemctl enable --now uci-inform.timer: done",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("log lacks %q:\n%s", want, out)
		}
	}
	if strings.Join(sc.calls, ";") != "enable --now uci-inform.timer" {
		t.Errorf("unchanged units must not reload: %v", sc.calls)
	}
	if ok, err := Check(ctx, opt); !ok || err != nil {
		t.Errorf("check after install: %v %v", ok, err)
	}

	// A firmware update removed a unit: install repairs it.
	if err := os.Remove(filepath.Join(opt.UnitDir, "uci-inform.timer")); err != nil {
		t.Fatal(err)
	}
	if ok, _ := Check(ctx, opt); ok {
		t.Error("check must fail with a unit missing")
	}
	sc.calls = nil
	if err := Install(ctx, opt); err != nil {
		t.Fatal(err)
	}
	if strings.Join(sc.calls, ";") != "daemon-reload;enable --now uci-inform.timer" {
		t.Errorf("repair calls: %v", sc.calls)
	}

	// A new binary replaces the installed one.
	if err := os.WriteFile(opt.Exe, []byte("binary v2"), 0o755); err != nil {
		t.Fatal(err)
	}
	if ok, _ := Check(ctx, opt); ok {
		t.Error("check must fail with an outdated binary")
	}
	if err := Install(ctx, opt); err != nil {
		t.Fatal(err)
	}
	if read(t, filepath.Join(opt.Dir, "uci-inform")) != "binary v2" {
		t.Error("binary not updated")
	}

	// Installing from the installed binary itself copies nothing.
	opt.Exe = filepath.Join(opt.Dir, "uci-inform")
	if err := Install(ctx, opt); err != nil {
		t.Fatal(err)
	}
}

func TestInstallDryRun(t *testing.T) {
	opt, sc, out := setup(t)
	opt.DryRun = true
	if err := Install(context.Background(), opt); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(opt.Dir); !errors.Is(err, os.ErrNotExist) || len(sc.calls) != 0 {
		t.Errorf("dry run changed something: %v", sc.calls)
	}
	if !strings.Contains(out.String(), "uci-inform: would be created from") || !strings.Contains(out.String(), "uci-inform.timer: would be created") || !strings.Contains(out.String(), "daemon-reload: would run") {
		t.Errorf("out:\n%s", out)
	}
}

func TestInstallSystemctlError(t *testing.T) {
	opt, sc, _ := setup(t)
	if err := Install(context.Background(), opt); err != nil {
		t.Fatal(err)
	}
	sc.fail = "enable"
	if err := Install(context.Background(), opt); err == nil {
		t.Error("enable failure must be returned")
	}
}

func TestCheckInactive(t *testing.T) {
	opt, sc, _ := setup(t)
	ctx := context.Background()
	if err := Install(ctx, opt); err != nil {
		t.Fatal(err)
	}
	sc.off = true
	if ok, _ := Check(ctx, opt); ok {
		t.Error("check must fail when the timer is not active")
	}
}

func TestUninstall(t *testing.T) {
	opt, sc, out := setup(t)
	ctx := context.Background()
	if err := Install(ctx, opt); err != nil {
		t.Fatal(err)
	}
	sc.calls = nil
	sc.fail = "stop" // Not loaded: ignored.
	if err := Uninstall(ctx, opt); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"uci-inform.service", "uci-inform.timer"} {
		if _, err := os.Stat(filepath.Join(opt.UnitDir, n)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s not removed", n)
		}
	}
	if _, err := os.Stat(filepath.Join(opt.Dir, "env")); err != nil {
		t.Error("uninstall must keep the env file")
	}
	if !strings.Contains(out.String(), "uci-inform.service: removed") || !strings.Contains(out.String(), "stop uci-inform.service: skipped (not loaded)") {
		t.Errorf("uninstall log:\n%s", out)
	}
	if strings.Join(sc.calls, ";") != "disable --now uci-inform.timer;stop uci-inform.service;daemon-reload" {
		t.Errorf("calls: %v", sc.calls)
	}
	// Twice is fine.
	if err := Uninstall(ctx, opt); err != nil {
		t.Error(err)
	}
}

func TestRunUsage(t *testing.T) {
	var out bytes.Buffer
	for _, args := range [][]string{{"-nope"}, {"extra"}, {"-dir", "relative/path"}} {
		if err := Run(context.Background(), "install", args, &out); !errors.Is(err, ErrUsage) {
			t.Errorf("%v: %v", args, err)
		}
	}
	if err := Run(context.Background(), "uninstall", []string{"-check"}, &out); !errors.Is(err, ErrUsage) {
		t.Errorf("uninstall -check: %v", err)
	}
}

// The rendered units must stay byte-identical to what is deployed, so install is a no-op there.
func TestUnitsMatchDeployed(t *testing.T) {
	u, err := units(DefaultDir)
	if err != nil {
		t.Fatal(err)
	}
	svc := string(u["uci-inform.service"])
	for _, want := range []string{
		"EnvironmentFile=/data/uci-inform/env\n",
		"ExecStart=/data/uci-inform/uci-inform -output none -timeout 2m\n",
		"DynamicUser=yes\n", "AmbientCapabilities=CAP_NET_RAW\n", "MemoryMax=64M\n", "TimeoutStartSec=3min\n",
	} {
		if !strings.Contains(svc, want) {
			t.Errorf("service lacks %q", want)
		}
	}
}

// The README shows both units as install writes them for the default directory; keep it in step.
func TestREADMEShowsUnits(t *testing.T) {
	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	u, err := units(DefaultDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{serviceName, timerName} {
		if !strings.Contains(string(readme), "```ini\n"+string(u[name])+"```") {
			t.Errorf("README.md does not show the current %s (as installed in %s): update the section 'What install does'", name, DefaultDir)
		}
	}
}
