#!/usr/bin/env python3
"""
Tier-2 seeded-container JSON assertion script (issue #17).

Reads `box-audit --json` output from stdin and asserts that the
expected check_ids appear with expected severities, and (where useful)
that the finding message contains a regex.

Eight check_ids are asserted — one per seeded-state condition the
driver (test/install-seeded.sh) sets up in the container:

    security.new_port          (warn)  -> port 9999 listening
    security.fail2ban_banned   (alert) -> one IP banned on sshd (the floor)
    security.fail2ban_jail     (alert) -> one IP banned on recidive (discovered)
    security.ssh_fails         (warn)  -> >15 auth-fail journal lines
    system.cron_d_dropins       (warn)  -> /etc/cron.d/0box-audit-test
    system.user_cron            (warn)  -> non-empty root crontab
    system.failed_units         (warn)  -> box-audit-fail.service
    maintenance.apt_cache_stale (warn)  -> stamp file >48h old
    integrity.change            (warn)  -> /etc/passwd mutated vs baseline

Top-level JSON contract (status, timestamp, host, findings) is also
verified — same shape the install-ci tier-1 job implicitly relies on.
The `counts` block (suid_count, outbound_remote_count, security_pending)
is asserted separately further down, with integer-type and non-negative
checks (issue #38 regression: the old code sourced counts from
findings[], which silently wrote 0 for every below-threshold box and
broke next-day delta mode).

Exit codes:
    0  all assertions passed
    1  one or more assertions failed (printed to stderr)
    2  JSON parsing or top-level contract failed (blocker; one
       bad-shape emission shouldn't be papered over by individual
       finding checks)

The CI job's negative variant (integration-seeded-regression) sed-mutates
seed.sh to skip the cron-d drop step; this script then sees no
system.cron_d_dropins finding, fails, and the workflow inverts the
failure into a pass — proving the gate has teeth.
"""
from __future__ import annotations

import json
import re
import sys
from typing import NamedTuple


class Expected(NamedTuple):
    check_id: str
    severity: str
    # Matched against f["message"]; None skips the check.
    message_regex: str | None
    # True when the audit legitimately emits >1 finding for this
    # check_id (e.g. integrity.change emits one warn per changed path
    # plus an aggregate info summary). Strict-count check is skipped
    # for these; we assert the message regex on the first matching
    # finding.
    multi_finding: bool = False


EXPECTED: list[Expected] = [
    # Issue #71: every baseline-dependent finding now names its remedy in
    # the message. The seeded assertions pin that the REMEDY text is
    # present (not just the fact) — a regression that drops the
    # self-documenting line fails the required gate here.
    Expected("security.new_port",          "warn",
             r"9999 is open \(not in baseline\).*--accept-port 9999.*--init to re-learn"),
    Expected("security.fail2ban_banned",   "alert", r"banned on sshd"),
    # F2 jail discovery: recidive is the only non-sshd jail with a banned IP,
    # so exactly one per-jail finding must appear (strict count). sshd is NOT
    # double-reported here — it stays on the fail2ban_banned floor above.
    Expected("security.fail2ban_jail",     "alert", r"banned on recidive"),
    Expected("security.ssh_fails",         "warn",  r"failed auth attempts"),
    Expected("system.cron_d_dropins",      "warn",
             r"unexpected drop-in\(s\): 0box-audit-test.*--accept-cron-d.*--init to re-learn"),
    Expected("system.user_cron",           "warn",  r"root's crontab"),
    Expected("system.failed_units",        "warn",  r"box-audit-fail"),
    Expected("maintenance.apt_cache_stale","warn",  r"stale"),
    # report_integrity emits one finding per changed crown-jewel path
    # AND an aggregate info summary when >=2 paths changed.
    Expected("integrity.change",          "warn",  r"changed /etc/passwd",
              multi_finding=True),
]


def main() -> int:
    raw = sys.stdin.read()
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as e:
        print(f"FAIL: --json output is not valid JSON: {e}", file=sys.stderr)
        return 2

    # Top-level contract — same shape the smoke harness asserts.
    missing = [k for k in ("status", "timestamp", "host", "findings")
               if k not in doc]
    if missing:
        print(f"FAIL: --json missing top-level keys: {missing}", file=sys.stderr)
        return 2

    findings = doc.get("findings", [])
    if not isinstance(findings, list):
        print("FAIL: --json 'findings' is not a list", file=sys.stderr)
        return 2

    # --- `counts` block (issue #38) ----------------------------------------
    # The persist sidecar that drives tomorrow's delta mode reads from
    # counts.* instead of findings[]. On a healthy seeded box, every one
    # of the three counts is below the absolute-threshold boundary, so
    # the OLD code would have recorded 0 for them — and tomorrow's delta
    # would have computed today's-live - 0 = today's-live. The fix is
    # the additive counts block populated from the live measurement
    # regardless of threshold.
    counts = doc.get("counts")
    if not isinstance(counts, dict):
        print("FAIL: --json missing 'counts' block (issue #38 regression: "
              "persisted sidecar would record 0 for below-threshold counts)",
              file=sys.stderr)
        return 1
    counts_failures = 0
    for field in ("suid_count", "outbound_remote_count", "security_pending"):
        v = counts.get(field)
        if not isinstance(v, int):
            print(f"FAIL: counts.{field} is not an integer (got: {v!r})",
                  file=sys.stderr)
            counts_failures += 1
            continue
        if v < 0:
            print(f"FAIL: counts.{field}={v} is negative", file=sys.stderr)
            counts_failures += 1
            continue
        print(f"PASS: counts.{field}={v}")
    if counts_failures:
        return 1

    # --- config_source (card t_1d83d094: upgrades never learn) --------------
    # The seeded install writes the five per-box config files before any
    # audit runs, so the lookups must read a LEARNED baseline — pin the
    # learned end of the enum on the real install surface. (The defaults
    # end is pinned by the smoke suite's bare-runner case: no
    # /var/lib/box-audit at all -> every lookup falls back.)
    if doc.get("config_source") != "learned":
        print(f"FAIL: --json config_source is not 'learned' (got: "
              f"{doc.get('config_source')!r})", file=sys.stderr)
        return 1
    print("PASS: config_source=learned")

    # Index findings by check_id for O(1) lookup; the script never
    # emits more than one finding per check_id today, but if that
    # ever changes the assertions will surface it (the dedup-by-id
    # step below).
    by_id: dict[str, list[dict]] = {}
    for f in findings:
        cid = f.get("check_id")
        if not cid:
            print(f"FAIL: a finding has no check_id: {f}", file=sys.stderr)
            return 2
        by_id.setdefault(cid, []).append(f)

    failures = 0
    for spec in EXPECTED:
        check_id = spec.check_id
        expected_sev = spec.severity
        msg_re = spec.message_regex
        matches = by_id.get(check_id, [])
        if not matches:
            print(f"FAIL: missing check_id {check_id}", file=sys.stderr)
            failures += 1
            continue
        if not spec.multi_finding and len(matches) > 1:
            print(f"FAIL: {check_id} appears {len(matches)} times "
                  f"(expected 1): {matches}", file=sys.stderr)
            failures += 1
            continue
        # For multi-finding IDs, assert severity on AT LEAST ONE match.
        # For single-finding IDs, matches[0] is the only one.
        sev_match = next(
            (m for m in matches if m.get("severity") == expected_sev),
            None,
        )
        if sev_match is None:
            print(f"FAIL: {check_id} no finding has severity={expected_sev!r} "
                  f"(got: {[m.get('severity') for m in matches]})",
                  file=sys.stderr)
            failures += 1
            continue
        if msg_re is not None:
            msg = sev_match.get("message", "")
            if not re.search(msg_re, msg):
                print(f"FAIL: {check_id} message={msg!r} "
                      f"does not match /{msg_re}/", file=sys.stderr)
                failures += 1
                continue
        print(f"PASS: {check_id} severity={sev_match.get('severity')} "
              f"message={sev_match.get('message', '')!r}")

    if failures:
        print(f"\nseeded: {len(EXPECTED) - failures}/{len(EXPECTED)} "
              f"check_ids passed, {failures} failed", file=sys.stderr)
        return 1
    print(f"\nseeded: {len(EXPECTED)}/{len(EXPECTED)} check_ids passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())