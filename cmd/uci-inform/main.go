// Command uci-inform captures one inform request from a UniFi Cable Internet modem (UCI),
// decrypts it, prints a summary and optionally publishes it to Home Assistant over MQTT.
//
//	# Live, on the UDM (needs CAP_NET_RAW), settings in a mode 600 env file:
//	uci-inform -env-file /data/uci-inform/env
//
//	# Install or repair the systemd timer (as root; copies itself to /data/uci-inform):
//	uci-inform install
//
//	# From a capture file:
//	tcpdump -i eth8 -w uci.pcap 'ether src d0:21:f9:xx:xx:xx and tcp dst port 8080'
//	UCI_AUTHKEY=... uci-inform -mac d0:21:f9:xx:xx:xx -pcap uci.pcap
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/csobrinho/uci-inform/internal/capture"
	"github.com/csobrinho/uci-inform/internal/problem"
	"github.com/csobrinho/uci-inform/internal/publish"
	"github.com/csobrinho/uci-inform/internal/settings"
	"github.com/csobrinho/uci-inform/internal/setup"
	"github.com/csobrinho/uci-inform/internal/uci"
)

// Exit codes.
const (
	exitOK      = 0 // Inform captured, decoded and published; modem operational.
	exitFailure = 1 // The run failed (see the problem code in the log) or publishing failed.
	exitUsage   = 2 // Invalid flags or settings.
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	// SIGINT/SIGTERM cancel the capture; deferred cleanup runs before exit.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	level := new(slog.LevelVar)
	slog.SetDefault(slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level})))

	if len(args) > 0 && (args[0] == "install" || args[0] == "uninstall") {
		return setupExit(setup.Run(ctx, args[0], args[1:], stdout))
	}

	cfg, err := settings.Parse(args, stderr)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return exitOK
	case err != nil:
		return exitUsage
	case cfg.Version:
		fmt.Fprintln(stdout, buildVersion())
		return exitOK
	case cfg.Debug:
		level.Set(slog.LevelDebug)
	}

	out := collect(ctx, cfg)
	// Publish even when interrupted: the outcome is still worth reporting.
	pubErr := publish.Publish(context.WithoutCancel(ctx), cfg.Publish, stdout, out)
	return exitCode(out.Err, pubErr)
}

// collect captures one inform and, unless only the raw packet is wanted, decodes and checks it.
func collect(ctx context.Context, cfg *settings.Settings) publish.Outcome {
	var o publish.Outcome
	if o.Inform, o.Err = capture.One(ctx, cfg.Source); o.Err != nil || cfg.Publish.Format == publish.Raw {
		return o
	}
	if o.Status, o.Payload, o.Err = uci.Decode(o.Inform.Body, cfg.Key); o.Err != nil {
		return o
	}
	o.Err = o.Status.Check()
	return o
}

// setupExit maps an install/uninstall error to an exit code.
func setupExit(err error) int {
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return exitOK
	case errors.Is(err, setup.ErrUsage):
		return exitUsage
	case errors.Is(err, setup.ErrNotInstalled):
		return exitFailure
	}
	slog.Error("setup failed", "err", err)
	return exitFailure
}

// exitCode logs the run and publish errors and maps them to an exit code.
func exitCode(runErr, pubErr error) int {
	code := exitOK
	if pubErr != nil {
		slog.Error("publish failed", "err", pubErr)
		code = exitFailure
	}
	if runErr != nil {
		slog.Error("run failed", "problem", problem.Of(runErr), "err", runErr)
		code = exitFailure
	}
	return code
}
