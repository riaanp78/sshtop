# sshtop

![Screenshot of SSHTOP](example_look.jpeg)

A zero-dependency `top`-style terminal monitor for SSH activity in Go. It reads SSH listening ports from `sshd_config`, detects the OS log source (`file` or `journald`), tracks active and in-progress connections, and ranks failed authentication attempts by IP address.

## Features

- **Dynamic port discovery:** Parses `/etc/ssh/sshd_config` (including `Include` directives and `Port` lines, defaulting to `22`).
- **OS-aware log detection:** Detects Red Hat/RHEL-family (`/var/log/secure`) and Debian/Ubuntu-family (`/var/log/auth.log`) log files, falling back to `journald` (`sshd` or `ssh` unit) when file logs are unavailable.
- **Live socket polling:** Reads `/proc/net/tcp` and `/proc/net/tcp6` every second for `TCP_ESTABLISHED` (`01`) sockets on configured SSH ports.
- **In-progress & failure tracking:** Tracks pre-authentication `sshd` / `sshd-session` PIDs as in-progress (with automatic stale-entry cleanup) and aggregates failed/invalid-user/preauth-drop events per IP with last seen login and timestamp.
- **Zero external dependencies:** Uses only the Go standard library and lightweight ANSI terminal refresh.

## Project Layout

```text
sshtop/
├── go.mod
├── main.go
├── build.sh
└── README.md
```

## Build & Run

### Build

```bash
./build.sh
```

Or build directly with Go:

```bash
go build -o sshtop .
```

### Run Live

Reading `/var/log/secure`, `/var/log/auth.log`, or `journald` typically requires elevated privileges:

```bash
sudo ./sshtop
```

### Test Against a Sample Log

```bash
./sshtop -log ./sample.log -from-start
```

## CLI Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-config` | `/etc/ssh/sshd_config` | Path to main OpenSSH server configuration file |
| `-log` | `""` | Override automatic log detection with a specific log file path |
| `-from-start` | `false` | Read the log file from the beginning instead of starting near the end |

## Notes & Limitations

- **Log rotation:** File tailing checks `os.Stat` and file size on `EOF` so rotated or truncated logs are reopened.
- **IPv4 / IPv6 sockets:** `/proc/net/tcp` and `/proc/net/tcp6` parse hex addresses and ports in host/network hex format; IPv4-mapped IPv6 addresses are normalized to IPv4 when applicable.
- **Signal handling:** Exits cleanly on `SIGINT` (`Ctrl+C`) or `SIGTERM`.