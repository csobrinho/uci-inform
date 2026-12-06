package main

import "runtime/debug"

// version is set at build time with -ldflags "-X main.version=...".
var version = ""

// buildVersion returns the version and the Go toolchain it was built with.
func buildVersion() string {
	v := version
	if bi, ok := debug.ReadBuildInfo(); ok {
		if v == "" {
			v = bi.Main.Version
		}
		v += " " + bi.GoVersion
	}
	return v
}
