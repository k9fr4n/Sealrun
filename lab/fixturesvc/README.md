# fixturesvc — lab fixture service (test-only, issue #75)

`fixturesvc` is a minimal real service the packaged
agent/helper can start, stop and restart via SCM (Windows) or
systemd (Linux) during the phase 4C installed-system proofs.
It is never shipped in any product package and never invoked
by the agent or helper at runtime beyond ordinary service
control.

Behaviour:

- Flags: `-name NAME` (service name; on Windows the SCM
  service key name, default `SealrunLabSvc`), `-state FILE`
  (receipt file; default `$SEALRUN_LAB_STATE`, else
  `./fixturesvc-state.jsonl`).
- Every transition appends one JSON receipt line
  `{state, at, pid, service_name}` to the state file.
  States: `start_pending`, `running`, `stop_pending`,
  `stopped`. Receipt write failures are logged to stderr.
- Windows: hand-rolled SCM hosting over stdlib `syscall`
  lazy advapi32 bindings (`StartServiceCtrlDispatcherW`,
  `RegisterServiceCtrlHandlerExW`, `SetServiceStatus`);
  accepts STOP and SHUTDOWN. Launched outside SCM it falls
  back to a foreground loop with the same receipts.
- Linux: foreground loop writing the same receipts and
  sleeping until SIGTERM/SIGINT — the shape a `Type=simple`
  systemd unit drives.

Build: `go build -o fixturesvc ./lab/fixturesvc`
(cross-compile with `GOOS=windows` for Windows rows).

## systemd unit example

`/etc/systemd/system/sealrun-lab-fixturesvc.service`:

```ini
[Unit]
Description=Sealrun lab fixture service (test-only, issue #75)
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/fixturesvc -name SealrunLabSvc -state /var/lib/sealrun-lab/fixturesvc-state.jsonl
# Container note: inside a disposable lab container the
# service runs as root (User=root is the expected lab
# posture there, and the state path must be writable by the
# service user). On a real systemd host, prefer a dedicated
# unprivileged user owning the state directory instead.
User=root
Restart=no

[Install]
WantedBy=multi-user.target
```

Windows equivalent (elevated prompt, once per scenario
snapshot): `sc.exe create SealrunLabSvc binPath=
"<fixturesvc.exe> -name SealrunLabSvc -state <state.jsonl>"
start= demand`, then `sc.exe start SealrunLabSvc`.
