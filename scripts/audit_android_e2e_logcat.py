#!/usr/bin/env python3
"""
Strict Android Emulator E2E logcat & diagnostic auditor.

Turns passive emulator logcat dumps into hard CI bug-hunting gates:
  1. Fails on any crash in `logcat-crash.txt` (native crash, JNI abort, Rust panic, FATAL EXCEPTION)
  2. Fails on any ANR targeting the app package
  3. Fails on any SELinux `avc: denied` attributable to the app package
  4. Fails on any `sending message to a Handler on a dead thread` from app PIDs
  5. Collects all `StrictMode` violations and `CloseGuard` warnings from app PIDs into
     `strictmode-and-warnings.txt` and fails if any StrictMode violation implicates app code
     or leaks an Activity / BroadcastReceiver / ServiceConnection / file:// URI.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

LOG_LINE_RE = re.compile(
    r"^(?P<ts>\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+)\s+"
    r"(?P<pid>\d+)\s+(?P<tid>\d+)\s+(?P<lvl>[VDIWEFA])\s+"
    r"(?P<tag>[^:]+?)\s*:\s*(?P<msg>.*)$"
)
START_PROC_RE_TEMPLATE = r"Start proc (\d+):{pkg}\b"
APP_FATAL_STRICTMODE_MARKERS = (
    "IntentReceiverLeaked",
    "ServiceConnectionLeaked",
    "ActivityLeaked",
    "FileUriExposedViolation",
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Audit Android Emulator E2E logcat for real bugs")
    parser.add_argument("artifact_dir", type=Path, help="Directory containing logcat-full.txt and logcat-crash.txt")
    parser.add_argument(
        "--package",
        default="io.github.rustclashlabs.rustclash.debug",
        help="Target Android debug applicationId",
    )
    parser.add_argument(
        "--app-namespace",
        default="io.github.rustclashlabs.rustclash",
        help="App Java/Kotlin package prefix for attributing StrictMode stack traces",
    )
    return parser.parse_args()


def discover_app_pids(lines: list[str], package: str) -> set[str]:
    pids: set[str] = set()
    start_re = re.compile(START_PROC_RE_TEMPLATE.format(pkg=re.escape(package)))
    for line in lines:
        m = start_re.search(line)
        if m:
            pids.add(m.group(1))
        # Also detect instrumentation process PID from TestRunner / RustClash E2E tags
        lm = LOG_LINE_RE.match(line)
        if lm:
            tag = lm.group("tag").strip()
            if tag in ("RustClashE2E", "RustClashFlowE2E", "RustClashUiE2E", "RustClashChaosE2E"):
                pids.add(lm.group("pid"))
    return pids


def main() -> int:
    args = parse_args()
    artifact_dir: Path = args.artifact_dir
    full_path = artifact_dir / "logcat-full.txt"
    crash_path = artifact_dir / "logcat-crash.txt"
    report_path = artifact_dir / "strictmode-and-warnings.txt"

    failures: list[str] = []

    # 1. Crash buffer must be strictly empty (ignoring logcat header banners).
    if crash_path.is_file():
        crash_lines = [
            ln.rstrip()
            for ln in crash_path.read_text(encoding="utf-8", errors="replace").splitlines()
            if ln.strip() and not ln.startswith("--------- beginning of ")
        ]
        if crash_lines:
            failures.append(
                f"logcat-crash.txt contains {len(crash_lines)} non-empty crash line(s); "
                f"first: {crash_lines[0]}"
            )

    if not full_path.is_file():
        print(f"[logcat-audit] ERROR: missing {full_path}", file=sys.stderr)
        return 1

    lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
    app_pids = discover_app_pids(lines, args.package)
    print(f"[logcat-audit] Package={args.package} discovered app PIDs={sorted(app_pids)}")

    anr_hits: list[str] = []
    selinux_hits: list[str] = []
    dead_thread_hits: list[str] = []
    closeguard_hits: list[str] = []
    e2e_highlights: list[str] = []

    # Group consecutive StrictMode lines belonging to our app PIDs by (pid, tid).
    strictmode_blocks: list[list[str]] = []
    active_sm_block: list[str] = []
    active_sm_key: tuple[str, str] | None = None

    def flush_sm() -> None:
        nonlocal active_sm_block, active_sm_key
        if active_sm_block:
            strictmode_blocks.append(active_sm_block)
            active_sm_block = []
            active_sm_key = None

    avc_app_marker = f"app={args.package}"
    anr_pattern = re.compile(rf"\bANR in {re.escape(args.package)}\b")

    for idx, line in enumerate(lines, 1):
        lm = LOG_LINE_RE.match(line)
        pid = lm.group("pid") if lm else ""
        tid = lm.group("tid") if lm else ""
        tag = lm.group("tag").strip() if lm else ""
        msg = lm.group("msg") if lm else line

        if tag == "StrictMode" and pid in app_pids:
            key = (pid, tid)
            if active_sm_key == key and not msg.startswith("StrictMode policy violation"):
                active_sm_block.append(f"L{idx}: {line}")
            else:
                flush_sm()
                active_sm_key = key
                active_sm_block = [f"L{idx}: {line}"]
            continue
        elif active_sm_key is not None and (pid, tid) == active_sm_key and tag != "StrictMode":
            flush_sm()

        if anr_pattern.search(line):
            anr_hits.append(f"L{idx}: {line}")

        if "avc:" in line and "denied" in line:
            if avc_app_marker in line or (pid in app_pids and "app_data_file" in line):
                selinux_hits.append(f"L{idx}: {line}")

        if pid in app_pids and "sending message to a Handler on a dead thread" in line:
            dead_thread_hits.append(f"L{idx}: {line}")

        if pid in app_pids and "A resource failed to call " in line:
            closeguard_hits.append(f"L{idx}: {line}")

        if tag in ("RustClashChaosE2E", "RustClashE2E", "RustClashFlowE2E") and any(
            k in msg
            for k in (
                "Steady-state baseline",
                "Post-5-cycle resource check",
                "Hostile case [",
                "Post-handoff telemetry",
                "Post-TUN DNS/ping status",
                "Post Wi-Fi toggle status",
                "TUN data-plane [",
                "TUN HTTP [",
                "DemoCluster node switch",
                "Post-Doze/wake",
                "Post-airplane",
                "Subscription rollback",
            )
        ):
            e2e_highlights.append(f"L{idx}: [{tag}] {msg}")

    flush_sm()

    # Classify StrictMode blocks: app-attributed vs AOSP-framework-only.
    app_strictmode_blocks: list[list[str]] = []
    framework_strictmode_blocks: list[list[str]] = []
    for blk in strictmode_blocks:
        joined = "\n".join(blk)
        if args.app_namespace in joined or any(m in joined for m in APP_FATAL_STRICTMODE_MARKERS):
            app_strictmode_blocks.append(blk)
        else:
            framework_strictmode_blocks.append(blk)

    # Write detailed diagnostic report artifact.
    report_sections: list[str] = [
        f"Package: {args.package}",
        f"App PIDs: {sorted(app_pids)}",
        f"ANR hits: {len(anr_hits)}",
        f"SELinux AVC hits: {len(selinux_hits)}",
        f"Dead-thread Handler hits: {len(dead_thread_hits)}",
        f"App-attributed StrictMode blocks: {len(app_strictmode_blocks)}",
        f"Framework-only StrictMode blocks: {len(framework_strictmode_blocks)}",
        f"CloseGuard resource warnings: {len(closeguard_hits)}",
        "",
    ]

    if e2e_highlights:
        report_sections.append("=== E2E Telemetry & Resource Highlights ===")
        report_sections.extend(e2e_highlights)
        report_sections.append("")

    if anr_hits:
        report_sections.append("=== ANR Hits (FAIL) ===")
        report_sections.extend(anr_hits)
        report_sections.append("")

    if selinux_hits:
        report_sections.append("=== SELinux AVC Denials for App (FAIL) ===")
        report_sections.extend(selinux_hits)
        report_sections.append("")

    if dead_thread_hits:
        report_sections.append("=== Dead-Thread Handler Exceptions (FAIL) ===")
        report_sections.extend(dead_thread_hits)
        report_sections.append("")

    if app_strictmode_blocks:
        report_sections.append("=== App-Attributed StrictMode Violations (FAIL) ===")
        for idx, blk in enumerate(app_strictmode_blocks, 1):
            report_sections.append(f"--- App StrictMode #{idx} ---")
            report_sections.extend(blk)
        report_sections.append("")

    if framework_strictmode_blocks:
        report_sections.append("=== Framework-Only StrictMode Blocks (Diagnostic) ===")
        for idx, blk in enumerate(framework_strictmode_blocks, 1):
            report_sections.append(f"--- Framework StrictMode #{idx} ---")
            report_sections.extend(blk)
        report_sections.append("")

    if closeguard_hits:
        report_sections.append("=== CloseGuard Unclosed Resource Warnings (Diagnostic) ===")
        report_sections.extend(closeguard_hits)
        report_sections.append("")

    report_path.write_text("\n".join(report_sections), encoding="utf-8")

    # Print concise summary to CI stdout.
    if e2e_highlights:
        print("[logcat-audit] Telemetry highlights:")
        for hl in e2e_highlights:
            print(f"  {hl}")

    if anr_hits:
        failures.append(f"Found {len(anr_hits)} ANR(s) in {args.package}: {anr_hits[0]}")
    if selinux_hits:
        failures.append(f"Found {len(selinux_hits)} SELinux AVC denial(s) for {args.package}: {selinux_hits[0]}")
    if dead_thread_hits:
        failures.append(
            f"Found {len(dead_thread_hits)} dead-thread Handler IllegalStateException(s): {dead_thread_hits[0]}"
        )
    if app_strictmode_blocks:
        first_line = app_strictmode_blocks[0][0]
        failures.append(
            f"Found {len(app_strictmode_blocks)} app-attributed StrictMode violation(s); first: {first_line}"
        )

    if framework_strictmode_blocks:
        print(
            f"[logcat-audit] Note: {len(framework_strictmode_blocks)} framework-only StrictMode block(s) "
            f"recorded in {report_path.name}:"
        )
        for blk in framework_strictmode_blocks[:3]:
            for ln in blk[:12]:
                print(f"  {ln}")
    if closeguard_hits:
        print(f"[logcat-audit] Note: {len(closeguard_hits)} CloseGuard warning(s) in app PID(s):")
        for cg in closeguard_hits[:5]:
            print(f"  {cg}")

    if failures:
        print("[logcat-audit] FAILED hard quality gates:", file=sys.stderr)
        for fmsg in failures:
            print(f"  - {fmsg}", file=sys.stderr)
        return 1

    print("[logcat-audit] PASSED all hard quality gates (0 crashes, 0 ANRs, 0 app SELinux denials, 0 dead-thread Handlers, 0 app StrictMode leaks).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
