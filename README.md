# uci-inform

Monitors a UniFi Cable Internet modem (UCI) from the UniFi console it reports to, and publishes its
DOCSIS status to Home Assistant over MQTT: locked channels, power, SNR, codeword errors, T3/T4
timeouts and the last critical event.

The UCI sends its full status to the console every ~48 s as an encrypted "inform" request. A systemd
timer runs `uci-inform` every 10 minutes: it captures one inform from the WAN interface, decrypts it
with the modem's key, and publishes the result. Nothing is installed on the modem, and the UniFi
controller is not touched.

## How it works

```mermaid
flowchart LR
    UCI["UCI cable modem"] -- "inform: HTTP POST<br/>AES-GCM + zlib" --> UDM["UniFi console<br/>eth8 :8080"]
    UDM --> CTRL["UniFi controller<br/>(unchanged)"]
    UDM -. "AF_PACKET + kernel BPF<br/>(copy of the packets)" .-> TCP
    subgraph app["uci-inform (every 10 minutes)"]
        TCP["reassemble TCP"] --> DEC["decrypt"] --> VAL["parse and validate"]
    end
    VAL -- "MQTT discovery + state" --> HA["Home Assistant"]
```

Decisions:

- **Own packet capture, no tcpdump or libpcap.** An AF_PACKET socket with a classic BPF filter
  (modem MAC + TCP port) attached in the kernel before the socket is bound: only the modem's packets
  reach the process (about 5 per inform). Static binary, no cgo.
- **Single shot, scheduled by systemd.** No daemon to leak memory over weeks: each run opens one
  socket, finds one inform, publishes, exits. Every exit path closes everything (tested for
  goroutine and file descriptor leaks).
- **Sandboxed.** The service runs as a throwaway user with only `CAP_NET_RAW`, a read-only system,
  64 MB memory, 20% CPU and a 3 minute limit.
- **No state.** Codeword counters are published as cumulative totals (`total_increasing`); Home
  Assistant handles the reset when the modem reboots.
- **Fail loudly.** Every run publishes a `problem` code. A payload that is missing data (e.g. after a
  firmware change) is `parse_failed`, not zeros.
- **Key from configuration.** The modem's `x_authkey` comes from the env file. It only changes if the
  modem is removed and adopted again.

## Home Assistant

One device, "UniFi UCI" (entity IDs `sensor.unifi_uci_*`), discovered automatically. The main entities answer "is something
wrong?"; the diagnostic ones help work out why.

| Main | |
|---|---|
| Online, Problem | Cable interface operational; the run itself failed (attribute `detail` in the diagnostic Problem enum) |
| Downstream / OFDM / Upstream / OFDMA locked channels | Attributes: in-use channels, hardware slots and the per-channel list |
| Downstream SNR min, power min/max; Upstream power max | Worst signal values |
| Downstream uncorrectable codewords | Lost data (cumulative since the modem booted) |
| T3 timeouts (1h) | Upstream ranging failures |

| Diagnostic | |
|---|---|
| Problem (enum) | `none`, `no_inform`, `decrypt_failed`, `parse_failed`, `not_operational`, `capture_failed`, … with `detail` |
| Cable state, DOCSIS mode, Last boot, Reinit reason, Last update | Cable interface details |
| Downstream SNR avg, correctable codewords; OFDM/OFDMA power | Remaining signal values |
| T4 timeouts, sync losses, profile changes (1h); Last critical event | DOCSIS event log |

Entities become unavailable after 25 minutes without an update (`-expire-after`).

## Install

On the UniFi console (UDM, UDM-SE, UDM-Pro; linux/arm64), as root:

```sh
curl -fsSLo /tmp/uci-inform https://github.com/csobrinho/uci-inform/releases/latest/download/uci-inform
chmod +x /tmp/uci-inform
/tmp/uci-inform install  # copies itself to /data/uci-inform, installs the units, writes env template
vi /data/uci-inform/env  # fill in the settings below
/tmp/uci-inform install  # enables the timer
rm /tmp/uci-inform
```

To verify the download first, fetch `SHA256SUMS` from the same release and run
`sha256sum -c --ignore-missing SHA256SUMS`.

`/data` survives firmware updates; `/etc/systemd/system` may not. `uci-inform install` is idempotent:
run `/data/uci-inform/uci-inform install` again after an update (or from a scheduled job) to repair
the units. `install -check` exits 1 if anything is missing; `install -dry-run` shows what would
change; `uninstall` removes the units and keeps `/data/uci-inform`.

To upgrade, run `install` from the new binary. Logs: `journalctl -u uci-inform`.

### Settings (`/data/uci-inform/env`, mode 600)

| Variable | |
|---|---|
| `UCI_MAC` | The modem's MAC (UniFi Network → device) |
| `UCI_AUTHKEY` | The modem's `x_authkey`, 32 hex characters |
| `UCI_IFACE` | WAN interface the modem is on (default `eth8`) |
| `MQTT_URL` | e.g. `tcp://homeassistant.local:1883` |
| `MQTT_USER`, `MQTT_PASSWORD` | Broker credentials |

Every setting is also a flag (`uci-inform -h`); flags override the environment, which overrides the
env file.

## Run by hand

```sh
uci-inform -env-file /data/uci-inform/env                   # live: prints a JSON summary
uci-inform -env-file /data/uci-inform/env -debug            # shows each capture stage
uci-inform -mac d0:21:f9:xx:xx:xx -pcap uci.pcap            # replay a tcpdump capture (UCI_AUTHKEY in env)
uci-inform -mac d0:21:f9:xx:xx:xx -output raw > inform.bin  # dump the encrypted packet (no key needed)
```

Exit codes: 0 success, 1 the run failed (the log says which problem), 2 invalid settings.

## Build

Needs Go (the version in `go.mod` is downloaded automatically by any Go ≥ 1.21) and optionally `make`.
No cgo, no system libraries.

```sh
make check      # go mod tidy, gofmt, vet, golangci-lint, tests
make vulncheck  # govulncheck
make build      # bin/uci-inform for the console
make deploy     # build, copy to the console (ssh host "udm") and run install
make test-udm   # run the capture tests as root on the console (live socket tests)
```

Without make: `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w" ./cmd/uci-inform`.

GitHub Actions only calls these targets: CI runs `make check` (tests with `-race`), `make vulncheck`
and `make build`. Pushing a tag `vX.Y.Z` runs `make test` and `make dist`, and attaches `uci-inform`
and `SHA256SUMS` to the release. Renovate keeps Go, modules, actions and tool versions current.

## Layout

| Path | |
|---|---|
| `cmd/uci-inform` | Entry point: settings, capture, decode, publish, exit code |
| `internal/capture` | AF_PACKET socket, BPF filter, pcap reader, TCP reassembly |
| `internal/inform` | UniFi inform packet decoder (AES-CBC/GCM, zlib/snappy) |
| `internal/uci` | UCI status JSON, validation, DOCSIS events, summaries |
| `internal/hass`, `internal/mqttpub`, `internal/publish` | Home Assistant discovery and MQTT |
| `internal/settings`, `internal/setup` | Flags/env file, `install`/`uninstall` |

## License

MIT, see [LICENSE](LICENSE).
