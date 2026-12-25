# Install and upgrade via install.sh

The one-time install (and every later upgrade) is a single command from a
repo checkout:

```bash
git clone https://github.com/ManningWorks/box-audit && cd box-audit
sudo ./install.sh
```

(or download the repo as a tarball/zip — `install.sh` only needs
`scripts/box-audit.sh` and `VERSION` beside it).

## What it does, in order

1. Sanity-checks `scripts/box-audit.sh` (`bash -n`, plus greps for
   `report_security` and `--json`) *before* anything lands on the box — a
   truncated download fails here rather than at 9am.
2. Installs the script to `/usr/local/bin/box-audit` (0755).
3. Creates `/var/log/box-audit/` and writes the systemd service and timer
   units (same contents as the README's manual section, including the
   `StandardOutput=truncate:` rationale).
4. `daemon-reload` + `enable --now box-audit.timer`.
5. Verify gate: starts the service (this IS the first audit — it builds
   the file-integrity baseline), checks `Result=success` /
   `ExecMainStatus=0`, parses `latest.json`, and confirms the timer is
   active with a real next-run time. Non-zero exit on any failure — a
   timer that fails silently every morning is the failure mode this whole
   procedure exists to prevent.

## Installs learn the box

On any interactive install or upgrade (TTY attached, not `--ci`, not
`--no-init`), `install.sh` runs the script's own `--init` *before* the
verify gate to snapshot the box's actual ports, timers, and `/etc/cron.d`
entries into `/var/lib/box-audit/` — the baseline is real from minute one
instead of the generic seeded defaults. The install summary reports what
was learned, including the old-vs-new port delta (an upgrade's re-learn is
an amnesty: what's live at that moment is what's trusted after it, so the
delta is the line that shows a hand-edited value losing trust). Pass
`--no-init` to keep the seeded defaults (hand-tuned allowlists then
survive upgrades untouched), and `--ci` / container installs keep the
default behavior. If the install was non-interactive (the common agent
path) and the first report shows `security.new_port` findings for
services you deliberately run, run `sudo box-audit --init` (or
`sudo box-audit --accept-port N` for one port) — the finding names the
exact command.

## Idempotency and upgrades

The same command is the upgrade path. Targets are byte-compared before
writing, so a re-run only touches files that actually changed, and a
customized `OnCalendar` in the timer is detected and left untouched
(warned, never silently clobbered).

## Webhook delivery (optional)

`scripts/notify-webhook.sh` POSTs `latest.json` to
`$BOX_AUDIT_WEBHOOK_URL` (env or `/etc/default/box-audit`). Wire it in
with a systemd drop-in, not a second unit:

```bash
sudo systemctl edit box-audit.service
```

```ini
[Service]
ExecStartPost=/usr/local/bin/notify-webhook.sh
```

Then `sudo systemctl daemon-reload`. `ExecStartPost` runs after the main
process exits, so the POST carries this run's fresh snapshot and
`latest.json` stays intact for pull readers. Don't replace `ExecStart`
with a pipe into the notifier: the pipe eats the run's output, the
notifier doesn't read stdin, and the unit's `truncate:` capture would
then overwrite `latest.json` with nothing. The verify gate still applies
to the file; the webhook POST now also counts toward unit success.

The delivery philosophy behind this (pull by default, push opt-in) is in
the README's "Getting the report off the box" section.

## Pitfalls

- Run the verify gate before declaring done. A unit that fails silently
  every day is worse than no unit.
- Check sudo policy before the first service run: the script probes
  `sudo -n` per command (`fail2ban-client`, `docker`) and degrades the
  check when the probe fails, which is easy to miss in JSON output.
- Keep the timer daily. Hourly re-runs generate noise the user learns to
  ignore, which defeats a delta audit.
- Install the upstream script as-is; wrap or fork for local changes so the
  next update doesn't silently revert them.
- Create `/var/log/box-audit/` before the first service run, not after.
  (install.sh does this; relevant only for manual installs.)
