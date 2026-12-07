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
| Downstream / OFDM / Upstream / OFDMA locked channels | Attributes: in-use channels, hardware slots and `channel_list`, one row per slot with `status` (`locked`, `not_locked`, `unused`) |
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

### Per-channel sensors

Each "locked channels" sensor carries the whole channel table in its `channel_list` attribute, one row
per hardware slot:

| Sensor | Slots |
|---|---|
| `sensor.unifi_uci_downstream_locked_channels` | Downstream SC-QAM |
| `sensor.unifi_uci_ofdm_downstream_locked_channels` | OFDM downstream |
| `sensor.unifi_uci_upstream_locked_channels` | Upstream SC-QAM |
| `sensor.unifi_uci_ofdma_upstream_locked_channels` | OFDMA upstream |

| Field | |
|---|---|
| `id` | Slot number, as the modem reports it (not the CMTS channel ID) |
| `status` | `locked`, `not_locked` (assigned, lost lock) or `unused` (no channel; values are `null`) |
| `locked` | `true` when `status` is `locked` |
| `freq_mhz`, `power_dbmv` | Frequency and power |
| `snr_db`, `correctable`, `uncorrectable` | Downstream only; codewords since the modem booted |
| `modulation` | Downstream and upstream |
| `type` | Upstream only |

To graph or alert on one channel, add a [template sensor](https://www.home-assistant.io/integrations/template/)
(`configuration.yaml`, or Settings → Helpers → Template). For example, downstream slot 4:

```yaml
template:
  - sensor:
      - name: "UCI downstream 4 SNR"
        unit_of_measurement: dB
        state_class: measurement
        state: >
          {% set c = state_attr('sensor.unifi_uci_downstream_locked_channels', 'channel_list')
                     | default([], true) | selectattr('id', 'eq', 4) | first | default({}) %}
          {{ c.snr_db if c.status == 'locked' else none }}
        attributes:
          status: >
            {% set c = state_attr('sensor.unifi_uci_downstream_locked_channels', 'channel_list')
                       | default([], true) | selectattr('id', 'eq', 4) | first | default({}) %}
            {{ c.status | default('missing') }}

      - name: "UCI downstream 4 uncorrectable"
        state_class: total_increasing
        state: >
          {% set c = state_attr('sensor.unifi_uci_downstream_locked_channels', 'channel_list')
                     | default([], true) | selectattr('id', 'eq', 4) | first | default({}) %}
          {{ c.uncorrectable if c.status == 'locked' else none }}
```

Change the slot number, the field (`power_dbmv`, `correctable`, …) or the source sensor for other
channels. The state is `unknown` while the slot is not locked; the `status` attribute says why.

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

To upgrade, run `install` from the new binary. Logs: `journalctl -u uci-inform`.

### What `install` does

`uci-inform install` ([internal/setup/setup.go](internal/setup/setup.go)) runs as root and logs every step; `install -dry-run` shows the steps without
changing anything. `-dir` replaces `/data/uci-inform`.

1. Creates `/data/uci-inform`, mode 755 (the service user must reach the binary).
2. Copies itself to `/data/uci-inform/uci-inform` (755) if the content differs, atomically.
3. Creates `/data/uci-inform/env` from [a template](internal/setup/env.example), mode 600, only if it is missing. An existing env
   file is never read or replaced; only its mode is reset to 600.
4. Writes the two units below to `/etc/systemd/system` if their content differs, then runs
   `systemctl daemon-reload`.
5. Runs `systemctl enable --now uci-inform.timer`. If step 3 just created the env template, it stops
   before this step: fill in the file, then run `install` again.

Steps 1 to 4 change nothing that is already right, so `install` is safe to repeat. `/data` survives firmware
updates but `/etc/systemd/system` may not: run `/data/uci-inform/uci-inform install` after an update
(or from a scheduled job) to restore the units. `install -check` exits 1 if anything above is missing,
different or not enabled. `uninstall` disables the timer, deletes both units and reloads systemd; it
keeps `/data/uci-inform` (binary and env file).

`/etc/systemd/system/uci-inform.service` runs one capture and exits (template: [internal/setup/uci-inform.service.tmpl](internal/setup/uci-inform.service.tmpl), with `{{.Dir}}` replaced by the install directory):

```ini
[Unit]
Description=Capture one UCI cable modem inform and publish it to Home Assistant
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
# UCI_MAC, UCI_AUTHKEY, MQTT_URL, MQTT_USER, MQTT_PASSWORD. Read by systemd (root) before
# dropping privileges, so the file can stay root-only (chmod 600).
EnvironmentFile=/data/uci-inform/env
ExecStart=/data/uci-inform/uci-inform -output none -timeout 2m

# Least privilege: a throwaway user with only the capability to open a packet socket.
DynamicUser=yes
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=yes
RestrictAddressFamilies=AF_PACKET AF_INET AF_INET6 AF_UNIX AF_NETLINK
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native

# Never let it hurt the router: bounded memory/CPU/time, lowest priority.
MemoryMax=64M
CPUQuota=20%
TasksMax=32
Nice=10
TimeoutStartSec=3min
```

- **Settings:** systemd reads the env file as root before starting the program, so the file stays
  readable by root only.
- **Privileges:** `DynamicUser` runs it as a temporary unprivileged user whose only capability is
  `CAP_NET_RAW`, enough to open the packet socket. It cannot gain more (`NoNewPrivileges`).
- **Sandbox:** the system is read-only, home directories are hidden, `/tmp` and devices are private,
  kernel settings, modules and cgroups are protected, and only the socket types it needs are allowed.
- **Limits:** 64 MB of memory, 20% of one CPU, 32 tasks, low priority (nice 10), stopped after 3
  minutes. The capture itself gives up after 2 minutes without an inform.

`/etc/systemd/system/uci-inform.timer` starts it (template: [internal/setup/uci-inform.timer](internal/setup/uci-inform.timer)):

```ini
[Unit]
Description=Run uci-inform every 10 minutes

[Timer]
OnBootSec=3min
OnUnitActiveSec=10min
AccuracySec=30s

[Install]
WantedBy=timers.target
```

- First run 3 minutes after boot, then 10 minutes after each run started.
- `AccuracySec=30s` lets systemd shift a run by up to 30 seconds to group wake-ups.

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
