package settings

import (
	"bufio"
	"fmt"
	"log/slog"
	"os"
	"strings"
)

// envFile holds KEY=VALUE settings; lookups prefer the process environment.
type envFile map[string]string

// readEnvFile reads KEY=VALUE lines. Blank lines, # comments and a leading "export " are allowed;
// values may be quoted. An empty path gives an empty set.
func readEnvFile(path string) (envFile, error) {
	e := envFile{}
	if path == "" {
		return e, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("-env-file: %w", err)
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Mode().Perm()&0o077 != 0 {
		slog.Warn("env file is readable by others; chmod 600 it", "path", path, "mode", fi.Mode().Perm().String())
	}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(strings.TrimPrefix(line, "export "), "=")
		if !ok {
			return nil, fmt.Errorf("-env-file %s:%d: expected KEY=VALUE", path, n)
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		e[strings.TrimSpace(k)] = v
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("-env-file: %w", err)
	}
	return e, nil
}

// get returns key from the process environment, else from the file.
func (e envFile) get(key string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return e[key]
}

// pick returns flagVal if set, else key's value, else def.
func (e envFile) pick(flagVal, key, def string) string {
	if flagVal != "" {
		return flagVal
	}
	if v := e.get(key); v != "" {
		return v
	}
	return def
}
