#!/usr/bin/env bash
# Tier-2 driver: install-time baseline learning (issue #71).
#
#   bash test/install-learn.sh [image-tag]
#
# Proves the ONE deliberate write the installer makes — snapshotting the
# box's real state on a qualifying interactive install, fresh OR upgrade —
# and its negative
# variants (per AGENTS.md: every new gate gets the negative that proves
# its teeth). The learn step is driven by the installer's own TTY gate
# (interactive + non-CI, or forced with --learn), so a pty is
# needed: `docker exec` carries no TTY, and the tier-1 --ci surface is
# deliberately non-interactive. We boot a privileged systemd container
# (the same surface install-seeded.sh uses) and install through `script`,
# which allocates a pty so install.sh sees `-t 0` and learns.
#
# State control (repo rule: a seeded test never reads uncontrolled
# base-image state). The learn image (test/install-docker/learn/Dockerfile)
# is the MINIMAL base + iproute2 + cron — no fail2ban, no docker.io, no
# containerd — so the box's listening set, timer set, and /etc/cron.d are
# fully controlled by the driver's seeds below. We CREATE the entries the
# assertions read (a listener on 17777, a probe timer, a cron.d drop-in);
# we never assert on whatever the base image happens to run.
#
# Asserts:
#   1. fresh pty install LEARNS: the summary reports the learned ports /
#      timers / cron.d, and the on-disk config holds the SEEDED values
#      (17777 in the allowlist, probe-timer in the baseline, the drop-in
#      in cron-d) — i.e. the config matches the box's actual state.
#   2. a deliberately-open, unseeded port (18888, started AFTER install)
#      yields a security.new_port finding whose message carries the
#      --accept-port 18888 remedy (positive teeth for self-documenting
#      findings, on the real install surface).
#   3. `--no-init` skips learning: a fresh reinstall with the flag keeps
#      the seeded generic ports (22 53 80 443 631), not the learned 17777.
#   4. an upgrade LEARNS now (card t_1d83d094): a non-fresh install with no
#      baseline files learns anyway, and a hand-edited value is re-learned
#      away — the learn step reflects the box's live state. The old
#      "upgrades never learn / byte-identical allowlist" contract was the
#      defect this card fixes (every upgraded box was stuck on the hardcoded
#      five-port fallback, reporting every real service as a new port) and
#      is deliberately reversed here. The CI and --no-init gates SURVIVE:
#      a --ci / --no-init upgrade still does not learn and leaves the
#      on-disk config byte-identical.
#   5. `--learn` (no pty) forces the learn step on a fresh install — the
#      deterministic test seam the flag exists for (docker exec has no TTY):
#      a fresh non-interactive install that would NOT learn (no -t 0) learns
#      the seeded box state when --learn is passed.
#   6. `--ci --learn` does NOT learn — the force flag must not override the
#      CI no-learn contract (the gate checks CI_MODE before LEARN_FORCE).
#   7. shellcheck-clean is enforced by tier 1 across this file.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE_TAG="${1:-box-audit-install:learn}"

# shellcheck source=./install-lib.sh
# shellcheck disable=SC1091
source "$(dirname "$0")/install-lib.sh"

# Stage WORK once and share it across both builds (base + learn image).
# The learn Dockerfile's `FROM box-audit-base:test` requires that base
# image to exist; install the same way install-seeded.sh does: build the
# base first into a shared, registered WORK so both builds read the same
# repo snapshot.
LEARN_WORK="$(mktemp -d)"
LIB_CLEANUP_PATHS+=("$LEARN_WORK")
privileged_build "$REPO/test/install-docker/Dockerfile" "box-audit-base:test" "$LEARN_WORK"
privileged_build "$REPO/test/install-docker/learn/Dockerfile" "$IMAGE_TAG" "$LEARN_WORK"
privileged_prep "$IMAGE_TAG"

# --- controlled seeds -------------------------------------------------------
# All three are under driver control. The listener is backgrounded with
# setsid so it survives the exec subshell (same pattern install-seeded.sh
# uses for 9999).
# shellcheck disable=SC2016  # inner bash -c is deliberately single-quoted
privileged_exec /bin/bash -c '
    cat > /etc/systemd/system/probe-timer.timer <<UNIT
[Unit]
Description=box-audit learn-test timer
[Timer]
OnCalendar=daily
[Install]
WantedBy=timers.target
UNIT
    systemctl daemon-reload
    systemctl enable probe-timer.timer >/dev/null
    printf "probe-learn-cron-line\n" > /etc/cron.d/probe-learn-test
    setsid python3 -m http.server 17777 --bind 127.0.0.1 --directory /tmp \
        >/tmp/learn-http.log 2>&1 < /dev/null &
' >/dev/null
HTTP_READY=""
for _ in $(seq 1 30); do
    if privileged_exec ss -tlnH 2>/dev/null | grep -q ':17777 '; then
        HTTP_READY=yes
        break
    fi
    sleep 1
done
[[ -n "$HTTP_READY" ]] || { echo "test/install-learn.sh: listener 17777 did not bind" >&2; exit 1; }

# pty_install <install-args...>: run install.sh under `script` so stdin is a
# TTY and install.sh's interactive learn gate (fresh + `-t 0`) fires. `script`
# exits with the child's code, so set -e still catches a failed install.
pty_install() {
    docker exec "$CID" /bin/bash -c "script -qec 'cd /work && bash install.sh $*' /dev/null"
}
# plain_install <install-args...>: run install.sh WITHOUT a pty (docker exec
# carries no TTY, stdin from /dev/null), so install.sh's interactive `-t 0`
# gate is FALSE. This is the seam the `--learn` force flag exists to drive:
# a fresh install that would NOT learn without `--learn`. Same set -e
# propagation as pty_install (docker exec returns the child's code).
plain_install() {
    docker exec "$CID" /bin/bash -c "cd /work && bash install.sh $* </dev/null"
}
# *_captured <outfile> <install-args...>: the install above, but on a
# non-zero exit dump the captured output before exiting. A bare
# `pty_install ... > file` under set -e exits SILENTLY when the install
# fails — the output sits in <outfile> and the failing line is a command,
# not a conditional, so no FAIL branch is ever reached. A silent CI death
# that hides the installer's own error message (this exact hole cost a CI
# cycle on the 4c --no-init upgrade, security audit t_0af7815f follow-up).
# The verify-gate audit's stderr goes to the systemd journal (unit has
# StandardError=journal), so the failure path dumps the unit's journal
# tail too — that is where a failed audit's own error message lives.
_install_failure_dump() {
    local out="$1"; shift
    echo "test/install-learn.sh: FAIL — install exited non-zero; captured output:" >&2
    tail -40 "$out" >&2
    echo "test/install-learn.sh: box-audit service state + journal tail:" >&2
    docker exec "$CID" /bin/bash -c 'systemctl show box-audit.service -p Result -p ExecMainStatus --value 2>&1; journalctl -u box-audit.service --no-pager 2>&1 | tail -25' >&2 || true
    exit 1
}
pty_install_captured() {
    local out="$1"; shift
    if ! pty_install "$@" > "$out" 2>&1; then
        _install_failure_dump "$out" "$@"
    fi
}
plain_install_captured() {
    local out="$1"; shift
    if ! plain_install "$@" > "$out" 2>&1; then
        _install_failure_dump "$out" "$@"
    fi
}

# --- 1. fresh interactive install LEARNS ------------------------------------
FRESH_OUT="$(mktemp)"
LIB_CLEANUP_PATHS+=("$FRESH_OUT")
pty_install_captured "$FRESH_OUT" ""
if ! grep -q "learned baseline (from live box state)" "$FRESH_OUT"; then
    echo "test/install-learn.sh: FAIL — fresh pty install did not learn" >&2
    tail -30 "$FRESH_OUT" >&2
    exit 1
fi
echo "test/install-learn.sh: fresh pty install learned the baseline"
# The on-disk config must match the SEEDED (created) state, not the base
# image's. Each of the three seeded values must be present.
if ! privileged_exec grep -qxF 17777 /var/lib/box-audit/ports-allowlist.txt; then
    echo "test/install-learn.sh: FAIL — learned ports-allowlist lacks seeded port 17777" >&2
    privileged_exec cat /var/lib/box-audit/ports-allowlist.txt >&2 || true
    exit 1
fi
if ! privileged_exec grep -qxF probe-timer.timer /var/lib/box-audit/timers-baseline.txt; then
    echo "test/install-learn.sh: FAIL — learned timers-baseline lacks seeded probe-timer.timer" >&2
    privileged_exec cat /var/lib/box-audit/timers-baseline.txt >&2 || true
    exit 1
fi
if ! privileged_exec grep -qxF probe-learn-test /var/lib/box-audit/cron-d-allowlist.txt; then
    echo "test/install-learn.sh: FAIL — learned cron-d-allowlist lacks seeded probe-learn-test" >&2
    privileged_exec cat /var/lib/box-audit/cron-d-allowlist.txt >&2 || true
    exit 1
fi
echo "test/install-learn.sh: learned config matches the seeded box state (17777 / probe-timer / probe-learn-test)"

# F1: the learn event must be REPORTABLE. The install's verify gate ran
# the FIRST audit after the learn; that run's latest.json must carry the
# security.baseline_learned info finding (the digest-visible record of
# the blessing), with the learned counts in the message.
F1_LATEST="$(mktemp)"; LIB_CLEANUP_PATHS+=("$F1_LATEST")
if ! privileged_exec /usr/bin/cat /var/log/box-audit/latest.json > "$F1_LATEST" 2>/dev/null; then
    echo "test/install-learn.sh: FAIL — cannot read /var/log/box-audit/latest.json after fresh install" >&2
    exit 1
fi
F1_OUT="$(F1_LATEST="$F1_LATEST" python3 - <<'PY' || true
import json, os
d = json.load(open(os.environ["F1_LATEST"]))
hits = [f for f in d.get("findings", []) if f.get("check_id") == "security.baseline_learned"]
if len(hits) != 1:
    print("FAIL_COUNT " + repr(len(hits)))
elif hits[0].get("severity") != "info":
    print("FAIL_SEV " + repr(hits[0].get("severity")))
else:
    msg = hits[0].get("message", "")
    if "baseline learned" not in msg or "ports" not in msg or "timers" not in msg or "cron.d" not in msg:
        print("FAIL_MSG " + repr(msg))
    else:
        print("OK " + msg)
PY
)"
if [[ "$F1_OUT" == OK* ]]; then
    echo "test/install-learn.sh: first audit after the learn reported the event (${F1_OUT#OK })"
else
    echo "test/install-learn.sh: FAIL — learn-event assertion: $F1_OUT" >&2
    cat "$F1_LATEST" >&2
    exit 1
fi
# One-shot: the marker the consuming run dropped must be gone, and a
# SECOND audit must not re-fire the finding (a persisting finding would
# make every later report claim a fresh learn).
if privileged_exec test -e /var/lib/box-audit/.learned-at; then
    echo "test/install-learn.sh: FAIL — .learned-at marker survived the first audit after the learn (must be consumed)" >&2
    exit 1
fi
F1_SECOND="$(mktemp)"; LIB_CLEANUP_PATHS+=("$F1_SECOND")
if ! privileged_exec /usr/local/bin/box-audit --json > "$F1_SECOND" 2>/dev/null; then
    echo "test/install-learn.sh: FAIL — box-audit --json (post-learn second run) exited non-zero" >&2
    exit 1
fi
if python3 -c 'import json,sys; sys.exit(0 if any(f.get("check_id")=="security.baseline_learned" for f in json.load(open(sys.argv[1])).get("findings",[])) else 1)' "$F1_SECOND"; then
    echo "test/install-learn.sh: FAIL — second audit re-fired security.baseline_learned (must be one-shot)" >&2
    cat "$F1_SECOND" >&2
    exit 1
fi
echo "test/install-learn.sh: learn event is one-shot (marker consumed, second run silent)"
# F1: the learn summary must show the old-vs-new DELTA — on a fresh
# install the seeded generic set is "old" and the learned set "new", so
# the seeded-but-not-listening ports leave as "removed" and the seeded
# box port arrives as "added". The full list alone is the squint-at-17-
# ports failure mode the audit names.
if ! grep -E "ports delta: added:" "$FRESH_OUT" | grep -q 17777; then
    echo "test/install-learn.sh: FAIL — learn summary has no ports 'added:' delta line carrying 17777" >&2
    grep -E "delta:" "$FRESH_OUT" >&2 || echo "(no delta lines at all)" >&2
    exit 1
fi
if ! grep -E "ports delta: removed:" "$FRESH_OUT" | grep -q 631; then
    echo "test/install-learn.sh: FAIL — learn summary has no ports 'removed:' delta line (seeded 631 not listening)" >&2
    grep -E "delta:" "$FRESH_OUT" >&2 || echo "(no delta lines at all)" >&2
    exit 1
fi
echo "test/install-learn.sh: learn summary reports the old-vs-new delta (added: 17777 / removed: seeded set)"

# --- 2. unseeded open port -> new_port finding WITH the remedy --------------
# 17777 was learned (in the baseline), so a finding can't come from it. Open a
# NEW port the baseline never saw; it must fire security.new_port and name its
# --accept-port remedy (the self-documenting contract on the installed binary).
# shellcheck disable=SC2016
privileged_exec /bin/bash -c '
    setsid python3 -m http.server 18888 --bind 127.0.0.1 --directory /tmp \
        >/tmp/learn-http2.log 2>&1 < /dev/null &
' >/dev/null
for _ in $(seq 1 30); do
    if privileged_exec ss -tlnH 2>/dev/null | grep -q ':18888 '; then break; fi
    sleep 1
done
BA_JSON="$(mktemp)"; LIB_CLEANUP_PATHS+=("$BA_JSON")
if ! privileged_exec /usr/local/bin/box-audit --json > "$BA_JSON" 2>/dev/null; then
    echo "test/install-learn.sh: FAIL — box-audit --json (remedy run) exited non-zero" >&2
    exit 1
fi
if ! REMEDY_OUT="$(BA_JSON="$BA_JSON" python3 - <<'PY' || true
import json, os
d = json.load(open(os.environ["BA_JSON"]))
hits = [f for f in d.get("findings", []) if f.get("check_id") == "security.new_port"]
# 18888 must be the port flagged (17777 was learned away).
p18888 = [f for f in hits if "18888 is open (not in baseline)" in f.get("message", "")]
if not p18888:
    print("FAIL_NO_FINDING: 18888 not flagged as new_port: " + repr([f.get("message") for f in hits]))
    raise SystemExit(1)
msg = p18888[0]["message"]
if "--accept-port 18888" not in msg:
    print("FAIL_NO_REMEDY: message lacks --accept-port 18888: " + repr(msg))
    raise SystemExit(1)
if "--init to re-learn" not in msg:
    print("FAIL_NO_RELEARN: message lacks --init re-learn: " + repr(msg))
    raise SystemExit(1)
print("OK " + msg)
PY
)"; then
    echo "test/install-learn.sh: FAIL — new_port remedy assertion: $REMEDY_OUT" >&2
    cat "$BA_JSON" >&2
    exit 1
fi
echo "test/install-learn.sh: unseeded port 18888 fired new_port with the --accept-port remedy (${REMEDY_OUT#OK })"

# --- 3. --no-init skips learning (negative: seeded defaults kept) -----------
# Wipe the learned state to force a genuinely fresh install, then install with
# --no-init. The ports file must be the seeded generic set, NOT the learned
# 17777 — proof the flag suppresses the learn step.
privileged_exec /bin/bash -c 'rm -rf /var/lib/box-audit /usr/local/bin/box-audit /usr/local/share/box-audit'
NOINIT_OUT="$(mktemp)"
LIB_CLEANUP_PATHS+=("$NOINIT_OUT")
pty_install_captured "$NOINIT_OUT" --no-init
if grep -q "learned baseline (from live box state)" "$NOINIT_OUT"; then
    echo "test/install-learn.sh: FAIL — --no-init install still ran the learn step" >&2
    tail -30 "$NOINIT_OUT" >&2
    exit 1
fi
if ! privileged_exec /bin/bash -c 'grep -qx 22 /var/lib/box-audit/ports-allowlist.txt && grep -qx 631 /var/lib/box-audit/ports-allowlist.txt'; then
    echo "test/install-learn.sh: FAIL — --no-init did not keep the seeded generic ports" >&2
    privileged_exec cat /var/lib/box-audit/ports-allowlist.txt >&2 || true
    exit 1
fi
if privileged_exec grep -qxF 17777 /var/lib/box-audit/ports-allowlist.txt; then
    echo "test/install-learn.sh: FAIL — --no-init leaked the learned port 17777 into the allowlist" >&2
    exit 1
fi
echo "test/install-learn.sh: --no-init skipped learning (seeded generic ports kept, no learn step)"

# F1 negative (the teeth): --no-init does NOT learn, so no marker is
# dropped and the verify-gate run's latest.json must NOT carry the
# learn-event finding — a finding without a learn would be a false
# amnesty claim.
if privileged_exec test -e /var/lib/box-audit/.learned-at; then
    echo "test/install-learn.sh: FAIL — --no-init install left a .learned-at marker (no learn happened)" >&2
    exit 1
fi
F1_NOINIT_LATEST="$(mktemp)"; LIB_CLEANUP_PATHS+=("$F1_NOINIT_LATEST")
if ! privileged_exec /usr/bin/cat /var/log/box-audit/latest.json > "$F1_NOINIT_LATEST" 2>/dev/null; then
    echo "test/install-learn.sh: FAIL — cannot read latest.json after --no-init install" >&2
    exit 1
fi
if python3 -c 'import json,sys; sys.exit(0 if any(f.get("check_id")=="security.baseline_learned" for f in json.load(open(sys.argv[1])).get("findings",[])) else 1)' "$F1_NOINIT_LATEST"; then
    echo "test/install-learn.sh: FAIL — --no-init verify-gate run emitted security.baseline_learned (no learn happened)" >&2
    cat "$F1_NOINIT_LATEST" >&2
    exit 1
fi
echo "test/install-learn.sh: --no-init left no learn-event finding (negative teeth)"

# --- 4. upgrade LEARNS: non-fresh install with no baseline files -------------
# (card t_1d83d094) The IS_FRESH_INSTALL gate is gone from the learn step —
# an upgrade is exactly when a box's baseline should be re-checked, and
# --init is idempotent for a box whose baselines already exist. This is the
# deliberate REVERSAL of the contract this section used to pin ("upgrade
# leaves a hand-edited allowlist byte-identical and does not learn"): that
# behavior IS the defect.

# 4a. Non-fresh install with NO baseline files learns anyway. State from
#     section 3: binary installed (so the next install is an upgrade),
#     seeded generic defaults on disk. Delete the per-box config files to
#     reproduce the defect state an upgraded box is in (no learned
#     baseline — the upgrade path never seeded and never learned), then
#     upgrade interactively.
privileged_exec /bin/bash -c 'rm -f /var/lib/box-audit/ports-allowlist.txt /var/lib/box-audit/timers-baseline.txt /var/lib/box-audit/outbound-threshold.conf /var/lib/box-audit/cron-d-allowlist.txt /var/lib/box-audit/suid-threshold.conf'
UPG_LEARN_OUT="$(mktemp)"
LIB_CLEANUP_PATHS+=("$UPG_LEARN_OUT")
pty_install_captured "$UPG_LEARN_OUT" ""
if ! grep -q "learned baseline (from live box state)" "$UPG_LEARN_OUT"; then
    echo "test/install-learn.sh: FAIL — upgrade (non-fresh, no baseline files) did not learn" >&2
    tail -30 "$UPG_LEARN_OUT" >&2
    exit 1
fi
if ! privileged_exec grep -qxF 17777 /var/lib/box-audit/ports-allowlist.txt; then
    echo "test/install-learn.sh: FAIL — upgrade learned ports-allowlist lacks seeded port 17777" >&2
    privileged_exec cat /var/lib/box-audit/ports-allowlist.txt >&2 || true
    exit 1
fi
echo "test/install-learn.sh: upgrade with no baseline files learned the live box state (17777)"

# 4b. A hand-edited allowlist is re-learned away: the learn step runs --init
#     against LIVE state, so the baseline reflects the box, not stale hand
#     edits (operator customization rides --accept-* / accept-reasons.txt,
#     which --init never touches). Flips the old byte-identical assertion
#     deliberately — pin the new semantics so the flip is loud.
privileged_exec /bin/bash -c 'echo 4242 >> /var/lib/box-audit/ports-allowlist.txt'
pty_install_captured "$UPG_LEARN_OUT" ""
if privileged_exec grep -qxF 4242 /var/lib/box-audit/ports-allowlist.txt; then
    echo "test/install-learn.sh: FAIL — upgrade kept the hand-edited 4242 (learn step must re-learn from live state)" >&2
    privileged_exec cat /var/lib/box-audit/ports-allowlist.txt >&2 || true
    exit 1
fi
if ! privileged_exec grep -qxF 17777 /var/lib/box-audit/ports-allowlist.txt; then
    echo "test/install-learn.sh: FAIL — upgrade re-learn lost the live port 17777" >&2
    privileged_exec cat /var/lib/box-audit/ports-allowlist.txt >&2 || true
    exit 1
fi
echo "test/install-learn.sh: upgrade re-learned the baseline (hand-edit 4242 replaced by live state)"
# F1: the re-learn delta must show the hand-edit LEAVING the baseline —
# "removed: 4242" is the visible line for a value losing trust.
if ! grep -E "ports delta: removed:" "$UPG_LEARN_OUT" | grep -q 4242; then
    echo "test/install-learn.sh: FAIL — re-learn summary has no ports 'removed:' delta line carrying 4242" >&2
    grep -E "delta:" "$UPG_LEARN_OUT" >&2 || echo "(no delta lines at all)" >&2
    exit 1
fi
echo "test/install-learn.sh: re-learn summary reports the hand-edit leaving the baseline (removed: 4242)"

# 4c. Negatives on the upgrade path: --ci and --no-init upgrades still do
#     NOT learn (the CI / NO_INIT gates survive the IS_FRESH_INSTALL
#     removal) and leave the on-disk config byte-identical. Run with a pty
#     so the TTY leg of the gate is TRUE and any learn would come from the
#     gate branch itself, not from a missing TTY.
UPG_BEFORE="$(privileged_exec /usr/bin/sha256sum /var/lib/box-audit/ports-allowlist.txt | awk "{print \$1}")"
pty_install_captured "$UPG_LEARN_OUT" --ci
if grep -q "learned baseline (from live box state)" "$UPG_LEARN_OUT"; then
    echo "test/install-learn.sh: FAIL — --ci upgrade ran the learn step (CI must gate upgrades too)" >&2
    tail -30 "$UPG_LEARN_OUT" >&2
    exit 1
fi
UPG_AFTER="$(privileged_exec /usr/bin/sha256sum /var/lib/box-audit/ports-allowlist.txt | awk "{print \$1}")"
if [[ "$UPG_BEFORE" != "$UPG_AFTER" ]]; then
    echo "test/install-learn.sh: FAIL — --ci upgrade changed ports-allowlist.txt ($UPG_BEFORE -> $UPG_AFTER)" >&2
    exit 1
fi
echo "test/install-learn.sh: --ci upgrade did not learn and left the config byte-identical"
pty_install_captured "$UPG_LEARN_OUT" --no-init
if grep -q "learned baseline (from live box state)" "$UPG_LEARN_OUT"; then
    echo "test/install-learn.sh: FAIL — --no-init upgrade ran the learn step" >&2
    tail -30 "$UPG_LEARN_OUT" >&2
    exit 1
fi
UPG_AFTER="$(privileged_exec /usr/bin/sha256sum /var/lib/box-audit/ports-allowlist.txt | awk "{print \$1}")"
if [[ "$UPG_BEFORE" != "$UPG_AFTER" ]]; then
    echo "test/install-learn.sh: FAIL — --no-init upgrade changed ports-allowlist.txt ($UPG_BEFORE -> $UPG_AFTER)" >&2
    exit 1
fi
echo "test/install-learn.sh: --no-init upgrade did not learn and left the config byte-identical"

# --- 5. --learn (no pty) FORCES the learn step on a fresh install -----------
# The --learn force flag exists so the suites can drive the learn path
# deterministically (docker exec has no TTY, so the interactive -t 0 gate
# alone can't be hit in a plain docker-exec install). This is the positive
# teeth for the forced branch: wipe to a genuinely fresh install, then install
# via plain_install (NO pty, so -t 0 is FALSE and the box would NOT learn
# without the flag). With --learn the learn step MUST run and the on-disk
# config must hold the seeded box state (17777 / probe-timer / probe-learn-test
# are still live from the seeds above), proving the forced branch is exercised
# and not dead.
privileged_exec /bin/bash -c 'rm -rf /var/lib/box-audit /usr/local/bin/box-audit /usr/local/share/box-audit'
LEARNOUT="$(mktemp)"
LIB_CLEANUP_PATHS+=("$LEARNOUT")
plain_install_captured "$LEARNOUT" --learn
if ! grep -q "learned baseline (from live box state)" "$LEARNOUT"; then
    echo "test/install-learn.sh: FAIL — --learn (no pty) fresh install did not learn" >&2
    tail -30 "$LEARNOUT" >&2
    exit 1
fi
echo "test/install-learn.sh: --learn forced the learn step on a fresh non-interactive install"
# The forced learn must have captured the SEEDED box state (same three values
# section 1 asserts), not the seeded generic defaults — proof the forced branch
# ran --init against live state.
if ! privileged_exec grep -qxF 17777 /var/lib/box-audit/ports-allowlist.txt; then
    echo "test/install-learn.sh: FAIL — --learn learned ports-allowlist lacks seeded port 17777" >&2
    privileged_exec cat /var/lib/box-audit/ports-allowlist.txt >&2 || true
    exit 1
fi
if ! privileged_exec grep -qxF probe-timer.timer /var/lib/box-audit/timers-baseline.txt; then
    echo "test/install-learn.sh: FAIL — --learn learned timers-baseline lacks seeded probe-timer.timer" >&2
    privileged_exec cat /var/lib/box-audit/timers-baseline.txt >&2 || true
    exit 1
fi
if ! privileged_exec grep -qxF probe-learn-test /var/lib/box-audit/cron-d-allowlist.txt; then
    echo "test/install-learn.sh: FAIL — --learn learned cron-d-allowlist lacks seeded probe-learn-test" >&2
    privileged_exec cat /var/lib/box-audit/cron-d-allowlist.txt >&2 || true
    exit 1
fi
echo "test/install-learn.sh: --learn learned config matches the seeded box state (17777 / probe-timer / probe-learn-test)"

# --- 6. --ci --learn does NOT learn (CI precedence over the force flag) -----
# The learn gate is !CI_MODE && !NO_INIT && (-t 0 || LEARN_FORCE) — the
# IS_FRESH_INSTALL leg is gone (card t_1d83d094). CI_MODE is still checked
# before LEARN_FORCE, so --learn must NOT override the CI
# no-learn contract: a fresh --ci install with --learn keeps the seeded generic
# defaults (the CI branch of the gate, negative variant). Wipe to fresh first.
privileged_exec /bin/bash -c 'rm -rf /var/lib/box-audit /usr/local/bin/box-audit /usr/local/share/box-audit'
CI_LEARNOUT="$(mktemp)"; LIB_CLEANUP_PATHS+=("$CI_LEARNOUT")
plain_install_captured "$CI_LEARNOUT" --ci --learn
if grep -q "learned baseline (from live box state)" "$CI_LEARNOUT"; then
    echo "test/install-learn.sh: FAIL — --ci --learn still ran the learn step (CI must take precedence over the force flag)" >&2
    tail -30 "$CI_LEARNOUT" >&2
    exit 1
fi
if privileged_exec grep -qxF 17777 /var/lib/box-audit/ports-allowlist.txt; then
    echo "test/install-learn.sh: FAIL — --ci --learn leaked the learned port 17777 into the allowlist" >&2
    privileged_exec cat /var/lib/box-audit/ports-allowlist.txt >&2 || true
    exit 1
fi
if ! privileged_exec /bin/bash -c 'grep -qx 22 /var/lib/box-audit/ports-allowlist.txt && grep -qx 631 /var/lib/box-audit/ports-allowlist.txt'; then
    echo "test/install-learn.sh: FAIL — --ci --learn did not keep the seeded generic ports" >&2
    privileged_exec cat /var/lib/box-audit/ports-allowlist.txt >&2 || true
    exit 1
fi
echo "test/install-learn.sh: --ci --learn kept the seeded generic defaults (CI takes precedence over --learn)"

# --- 7. F2/F3 (security audit t_0af7815f): the manage path under a
#        permissive umask ----------------------------------------------------------------
# The manage path creates /var/lib/box-audit itself, so a root running
# `box-audit --init` with a permissive umask (0002) must still land the
# documented artifact model. Three discriminating asserts:
#   F3 (dir): a bare `mkdir -p` would land 0775 under umask 0002 — a
#       group/world-writable dir is the enabler for non-root pre-plant /
#       symlink redirect on the init writes. Must be 755.
#   F3 (files): the fresh files must land 0644, not the umask-derived
#       0664 (the temp+rename's tmp file is created under the same
#       umask — rename replaces the inode, so the tmp's mode becomes the
#       file's mode unless it is pinned).
#   F2 (atomicity): --init must REPLACE the file (temp+rename) — the
#       file's inode changes — not truncate it in place. A reader racing
#       the daily timer then sees the old file or the new one, never a
#       torn one. An in-place truncate keeps the inode, so the inode
#       compare is the deterministic teeth (the race window itself is
#       too small to pin deterministically).
#   (debris): no *.tmp* files left behind.
# State from section 6: a fresh --ci install (seeded box).
# 7a. dir + file CREATION under a permissive umask (wiped dir): F3's
#     discriminating site — who creates /var/lib/box-audit decides its
#     mode.
privileged_exec /bin/bash -c 'umask 0002 && rm -rf /var/lib/box-audit && /usr/local/bin/box-audit --init >/dev/null 2>&1' \
    || { echo "test/install-learn.sh: FAIL — --init under umask 0002 (wiped dir) exited non-zero" >&2; exit 1; }
DIR_MODE="$(privileged_exec /usr/bin/stat -c %a /var/lib/box-audit)"
if [[ "$DIR_MODE" != "755" ]]; then
    echo "test/install-learn.sh: FAIL — F3: CONFIG_DIR mode is $DIR_MODE after umask-0002 --init (must be 755)" >&2
    exit 1
fi
for f in ports-allowlist.txt timers-baseline.txt outbound-threshold.conf cron-d-allowlist.txt suid-threshold.conf; do
    F_MODE="$(privileged_exec /usr/bin/stat -c %a /var/lib/box-audit/$f)"
    if [[ "$F_MODE" != "644" ]]; then
        echo "test/install-learn.sh: FAIL — F3: $f mode is $F_MODE after umask-0002 --init (must be 644)" >&2
        exit 1
    fi
done
if ! privileged_exec grep -qxF 17777 /var/lib/box-audit/ports-allowlist.txt; then
    echo "test/install-learn.sh: FAIL — umask-0002 --init (wiped dir) did not re-learn the live port 17777" >&2
    privileged_exec cat /var/lib/box-audit/ports-allowlist.txt >&2 || true
    exit 1
fi
echo "test/install-learn.sh: umask-0002 --init over a wiped dir lands dir 755 / files 644 (F3)"
# 7b. ATOMIC rewrite over an existing file: the inode must change
#     (temp+rename), no temp debris may remain.
privileged_exec /bin/bash -c 'umask 0002 && echo OLDSENTINEL > /var/lib/box-audit/ports-allowlist.txt'
PORTS_INODE_BEFORE="$(privileged_exec /usr/bin/stat -c %i /var/lib/box-audit/ports-allowlist.txt)"
privileged_exec /bin/bash -c 'umask 0002 && /usr/local/bin/box-audit --init >/dev/null 2>&1' \
    || { echo "test/install-learn.sh: FAIL — --init under umask 0002 (existing dir) exited non-zero" >&2; exit 1; }
if ! privileged_exec /bin/bash -c 'ls /var/lib/box-audit/*.tmp* /var/lib/box-audit/.tmp* >/dev/null 2>&1'; then
    echo "test/install-learn.sh: no temp-file debris after --init"
else
    echo "test/install-learn.sh: FAIL — F2: temp-file debris left in /var/lib/box-audit:" >&2
    privileged_exec /bin/bash -c 'ls -la /var/lib/box-audit' >&2
    exit 1
fi
PORTS_INODE_AFTER="$(privileged_exec /usr/bin/stat -c %i /var/lib/box-audit/ports-allowlist.txt)"
if [[ "$PORTS_INODE_BEFORE" == "$PORTS_INODE_AFTER" ]]; then
    echo "test/install-learn.sh: FAIL — F2: --init rewrote ports-allowlist.txt in place (inode $PORTS_INODE_BEFORE unchanged; the rewrite must be an atomic temp+rename)" >&2
    exit 1
fi
echo "test/install-learn.sh: umask-0002 --init replaced the file atomically (inode $PORTS_INODE_BEFORE -> $PORTS_INODE_AFTER, no debris) (F2)"

echo "test/install-learn.sh: install-time learning PASSED"
