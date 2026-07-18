#!/usr/bin/env python3
"""
ClaudeCleaner — computer condition evaluator and enterprise-safe cleaner.

A single-file, cross-platform (Windows / macOS / Linux) maintenance tool:

  * ``check``  — evaluates the machine's condition (CPU, memory, disk,
                 uptime, temp bloat, large/stale files) and produces a
                 0-100 health score with actionable recommendations.
  * ``clean``  — reclaims disk space from well-known safe locations
                 (temp dirs, package-manager caches, browser caches,
                 stale logs). Dry-run by default; nothing is deleted
                 unless ``--apply`` is passed.
  * ``report`` — machine-readable JSON of the full health evaluation,
                 suitable for fleet monitoring / CI pipelines.

Design principles (enterprise use):
  - Standard library only; ``psutil`` is used opportunistically if present.
  - Never touches user documents, source code, or application data —
    only an explicit allowlist of cache/temp locations.
  - Age-gated deletion (default: files untouched for >= 1 day).
  - Dry-run by default, per-target accounting, JSON audit log.
  - Exit codes for automation: 0 = healthy, 1 = warnings, 2 = critical.
"""

from __future__ import annotations

import argparse
import ctypes
import datetime as _dt
import getpass
import json
import logging
import os
import platform
import shutil
import socket
import stat
import sys
import tempfile
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Iterable, Iterator, Optional

try:  # optional enhancement, never required
    import psutil  # type: ignore
except ImportError:  # pragma: no cover
    psutil = None

__version__ = "1.0.0"

LOG = logging.getLogger("claudecleaner")

IS_WINDOWS = platform.system() == "Windows"
IS_MACOS = platform.system() == "Darwin"
IS_LINUX = platform.system() == "Linux"

DAY_SECONDS = 86_400


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def human_bytes(num: float) -> str:
    """Format a byte count for humans (e.g. 1536 -> '1.5 KiB')."""
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if abs(num) < 1024.0 or unit == "PiB":
            return f"{num:.1f} {unit}" if unit != "B" else f"{int(num)} B"
        num /= 1024.0
    return f"{num:.1f} PiB"


def human_duration(seconds: float) -> str:
    seconds = int(seconds)
    days, rem = divmod(seconds, DAY_SECONDS)
    hours, rem = divmod(rem, 3600)
    minutes, _ = divmod(rem, 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    parts.append(f"{minutes}m")
    return " ".join(parts)


def safe_walk(root: Path) -> Iterator[Path]:
    """Yield files under *root*, never following symlinks, never raising."""
    try:
        with os.scandir(root) as entries:
            for entry in entries:
                try:
                    if entry.is_symlink():
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        yield from safe_walk(Path(entry.path))
                    elif entry.is_file(follow_symlinks=False):
                        yield Path(entry.path)
                except OSError:
                    continue
    except OSError:
        return


def dir_size(root: Path) -> int:
    total = 0
    for f in safe_walk(root):
        try:
            total += f.stat(follow_symlinks=False).st_size
        except OSError:
            continue
    return total


# --------------------------------------------------------------------------- #
# Condition evaluation
# --------------------------------------------------------------------------- #

@dataclass
class Finding:
    """A single observation about the machine's condition."""
    category: str
    severity: str          # "ok" | "warn" | "critical"
    message: str
    penalty: int = 0       # points subtracted from the health score
    recommendation: str = ""


@dataclass
class HealthReport:
    hostname: str
    user: str
    platform: str
    python: str
    generated_at: str
    score: int = 100
    grade: str = "A"
    findings: list = field(default_factory=list)
    metrics: dict = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2)


class ConditionEvaluator:
    """Collects system metrics and turns them into a scored health report."""

    def __init__(self, large_file_mb: int = 500, scan_home: bool = True):
        self.large_file_bytes = large_file_mb * 1024 * 1024
        self.scan_home = scan_home
        self.findings: list[Finding] = []
        self.metrics: dict = {}

    # -- metric collectors ------------------------------------------------- #

    def _add(self, category: str, severity: str, message: str,
             penalty: int = 0, recommendation: str = "") -> None:
        self.findings.append(Finding(category, severity, message,
                                     penalty, recommendation))

    def check_cpu(self) -> None:
        cores = os.cpu_count() or 1
        self.metrics["cpu_cores"] = cores
        if psutil is not None:
            pct = psutil.cpu_percent(interval=1.0)
            self.metrics["cpu_percent"] = pct
            if pct >= 90:
                self._add("cpu", "critical",
                          f"CPU usage is very high ({pct:.0f}%)", 15,
                          "Identify runaway processes (see top processes).")
            elif pct >= 70:
                self._add("cpu", "warn", f"CPU usage is elevated ({pct:.0f}%)",
                          7, "Close unused applications.")
            else:
                self._add("cpu", "ok", f"CPU usage is normal ({pct:.0f}%)")
        elif hasattr(os, "getloadavg"):
            load1, load5, load15 = os.getloadavg()
            self.metrics["loadavg"] = [load1, load5, load15]
            ratio = load5 / cores
            if ratio >= 1.5:
                self._add("cpu", "critical",
                          f"Load average {load5:.2f} is {ratio:.1f}x the "
                          f"{cores} available cores", 15,
                          "Identify runaway processes with 'top'.")
            elif ratio >= 0.8:
                self._add("cpu", "warn",
                          f"Load average {load5:.2f} is high for "
                          f"{cores} cores", 7,
                          "Close unused applications.")
            else:
                self._add("cpu", "ok",
                          f"Load average {load5:.2f} on {cores} cores is normal")
        else:
            self._add("cpu", "ok",
                      f"{cores} CPU cores detected (usage sampling "
                      "unavailable without psutil)")

    def _memory_stats(self) -> Optional[tuple[int, int]]:
        """Return (total_bytes, available_bytes) or None."""
        if psutil is not None:
            vm = psutil.virtual_memory()
            return vm.total, vm.available
        if IS_LINUX:
            info: dict[str, int] = {}
            try:
                with open("/proc/meminfo") as fh:
                    for line in fh:
                        key, _, rest = line.partition(":")
                        info[key.strip()] = int(rest.split()[0]) * 1024
                return info["MemTotal"], info.get(
                    "MemAvailable", info.get("MemFree", 0))
            except (OSError, KeyError, ValueError):
                return None
        if IS_WINDOWS:
            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]
            status = MEMORYSTATUSEX()
            status.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(  # type: ignore[attr-defined]
                    ctypes.byref(status)):
                return status.ullTotalPhys, status.ullAvailPhys
        return None

    def check_memory(self) -> None:
        stats = self._memory_stats()
        if stats is None:
            self._add("memory", "ok", "Memory statistics unavailable "
                      "on this platform (install psutil for details)")
            return
        total, available = stats
        used_pct = 100.0 * (total - available) / total if total else 0.0
        self.metrics["memory_total_bytes"] = total
        self.metrics["memory_available_bytes"] = available
        self.metrics["memory_used_percent"] = round(used_pct, 1)
        summary = (f"{human_bytes(available)} of {human_bytes(total)} "
                   f"available ({used_pct:.0f}% used)")
        if used_pct >= 92:
            self._add("memory", "critical", f"Memory pressure: {summary}", 15,
                      "Close memory-heavy applications or add RAM.")
        elif used_pct >= 80:
            self._add("memory", "warn", f"Memory usage high: {summary}", 7,
                      "Consider closing background applications.")
        else:
            self._add("memory", "ok", f"Memory healthy: {summary}")

    def check_disks(self) -> None:
        roots: list[Path] = []
        if IS_WINDOWS:
            drive_bits = ctypes.windll.kernel32.GetLogicalDrives()  # type: ignore[attr-defined]
            for i in range(26):
                if drive_bits & (1 << i):
                    root = Path(f"{chr(ord('A') + i)}:\\")
                    try:  # skip empty removable drives
                        shutil.disk_usage(root)
                        roots.append(root)
                    except OSError:
                        continue
        else:
            roots.append(Path("/"))
            home = Path.home()
            try:
                if shutil.disk_usage(home) != shutil.disk_usage("/"):
                    roots.append(home)
            except OSError:
                pass

        disks = []
        for root in roots:
            try:
                usage = shutil.disk_usage(root)
            except OSError:
                continue
            used_pct = 100.0 * usage.used / usage.total if usage.total else 0
            disks.append({
                "mount": str(root),
                "total_bytes": usage.total,
                "free_bytes": usage.free,
                "used_percent": round(used_pct, 1),
            })
            summary = (f"{root}: {human_bytes(usage.free)} free of "
                       f"{human_bytes(usage.total)} ({used_pct:.0f}% used)")
            if used_pct >= 95:
                self._add("disk", "critical", f"Disk almost full — {summary}",
                          20, "Run 'claudecleaner.py clean' and remove "
                          "large unused files.")
            elif used_pct >= 85:
                self._add("disk", "warn", f"Disk filling up — {summary}", 10,
                          "Run 'claudecleaner.py clean' to reclaim space.")
            else:
                self._add("disk", "ok", f"Disk healthy — {summary}")
        self.metrics["disks"] = disks

    def check_uptime(self) -> None:
        boot: Optional[float] = None
        if psutil is not None:
            boot = psutil.boot_time()
        elif IS_LINUX:
            try:
                with open("/proc/uptime") as fh:
                    boot = time.time() - float(fh.read().split()[0])
            except (OSError, ValueError):
                boot = None
        if boot is None:
            return
        uptime = time.time() - boot
        self.metrics["uptime_seconds"] = int(uptime)
        pretty = human_duration(uptime)
        if uptime > 30 * DAY_SECONDS:
            self._add("uptime", "warn",
                      f"System has been up for {pretty} without a reboot", 5,
                      "Reboot to apply pending updates and clear leaked "
                      "resources.")
        else:
            self._add("uptime", "ok", f"Uptime: {pretty}")

    def check_temp_bloat(self) -> None:
        temp = Path(tempfile.gettempdir())
        size = dir_size(temp)
        self.metrics["temp_dir"] = str(temp)
        self.metrics["temp_dir_bytes"] = size
        if size > 5 * 1024 ** 3:
            self._add("temp", "warn",
                      f"Temp directory holds {human_bytes(size)}", 8,
                      "Run 'claudecleaner.py clean --apply' to purge "
                      "stale temp files.")
        elif size > 1 * 1024 ** 3:
            self._add("temp", "warn",
                      f"Temp directory holds {human_bytes(size)}", 4,
                      "Run 'claudecleaner.py clean' to preview reclaimable "
                      "space.")
        else:
            self._add("temp", "ok",
                      f"Temp directory is tidy ({human_bytes(size)})")

    def check_large_files(self, limit: int = 10) -> None:
        if not self.scan_home:
            return
        home = Path.home()
        candidates: list[tuple[int, str]] = []
        scan_roots = [home / d for d in
                      ("Downloads", "Desktop", "Documents", "Videos")]
        scan_roots = [p for p in scan_roots if p.is_dir()] or [home]
        for root in scan_roots:
            for f in safe_walk(root):
                try:
                    size = f.stat(follow_symlinks=False).st_size
                except OSError:
                    continue
                if size >= self.large_file_bytes:
                    candidates.append((size, str(f)))
        candidates.sort(reverse=True)
        top = [{"path": p, "bytes": s} for s, p in candidates[:limit]]
        self.metrics["large_files"] = top
        if top:
            total = sum(item["bytes"] for item in top)
            self._add("storage", "warn",
                      f"{len(candidates)} file(s) over "
                      f"{human_bytes(self.large_file_bytes)} in your user "
                      f"folders (top {len(top)} total {human_bytes(total)})",
                      3, "Review the large-files list in the report and "
                      "archive or delete what you no longer need.")
        else:
            self._add("storage", "ok",
                      "No unusually large files in common user folders")

    def check_top_processes(self, limit: int = 5) -> None:
        if psutil is None:
            return
        procs = []
        for proc in psutil.process_iter(["name", "memory_info", "cpu_percent"]):
            try:
                mem = proc.info["memory_info"].rss if proc.info["memory_info"] else 0
                procs.append({"name": proc.info["name"] or "?",
                              "rss_bytes": mem})
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        procs.sort(key=lambda p: p["rss_bytes"], reverse=True)
        self.metrics["top_processes_by_memory"] = procs[:limit]

    # -- scoring ----------------------------------------------------------- #

    def evaluate(self) -> HealthReport:
        for check in (self.check_cpu, self.check_memory, self.check_disks,
                      self.check_uptime, self.check_temp_bloat,
                      self.check_large_files, self.check_top_processes):
            try:
                check()
            except Exception as exc:  # a broken probe must not kill the report
                LOG.debug("check %s failed: %s", check.__name__, exc)
                self._add(check.__name__.replace("check_", ""), "ok",
                          f"Check skipped ({exc.__class__.__name__})")

        score = max(0, 100 - sum(f.penalty for f in self.findings))
        grade = ("A" if score >= 90 else "B" if score >= 75 else
                 "C" if score >= 60 else "D" if score >= 40 else "F")
        return HealthReport(
            hostname=socket.gethostname(),
            user=getpass.getuser(),
            platform=f"{platform.system()} {platform.release()} "
                     f"({platform.machine()})",
            python=platform.python_version(),
            generated_at=_dt.datetime.now(_dt.timezone.utc).isoformat(),
            score=score,
            grade=grade,
            findings=[asdict(f) for f in self.findings],
            metrics=self.metrics,
        )


# --------------------------------------------------------------------------- #
# Cleaning
# --------------------------------------------------------------------------- #

@dataclass
class CleanTarget:
    """An allowlisted location that is safe to purge of stale files."""
    name: str
    path: Path
    description: str
    min_age_days: float = 1.0     # only delete files untouched this long
    enabled: bool = True


@dataclass
class CleanResult:
    target: str
    files_removed: int = 0
    dirs_removed: int = 0
    bytes_reclaimed: int = 0
    errors: int = 0


def discover_targets(include_system_temp: bool) -> list[CleanTarget]:
    """Build the allowlist of cache/temp locations for this platform.

    Only locations whose entire contents are regenerable caches or
    scratch data are ever listed. User documents are never touched.
    """
    home = Path.home()
    targets: list[CleanTarget] = []

    def add(name: str, path: Path, desc: str, min_age: float = 1.0) -> None:
        if path.is_dir():
            targets.append(CleanTarget(name, path, desc, min_age))

    # Scratch space
    add("user-temp", Path(tempfile.gettempdir()),
        "User/system temp directory", 1.0)
    if include_system_temp and not IS_WINDOWS:
        add("system-tmp", Path("/tmp"), "System /tmp (requires root)", 3.0)
        add("var-tmp", Path("/var/tmp"), "Persistent scratch (requires root)",
            14.0)

    # Package-manager caches (fully regenerable)
    add("pip-cache", home / ".cache" / "pip", "pip download cache", 0)
    add("pip-cache-win", home / "AppData" / "Local" / "pip" / "cache",
        "pip download cache", 0)
    add("npm-cache", home / ".npm" / "_cacache", "npm content cache", 0)
    add("yarn-cache", home / ".cache" / "yarn", "yarn cache", 0)
    add("uv-cache", home / ".cache" / "uv", "uv package cache", 0)

    # Browser caches (cache only — never cookies, history, or profiles)
    browser_caches = [
        ("chrome", home / ".cache" / "google-chrome"),
        ("chromium", home / ".cache" / "chromium"),
        ("firefox", home / ".cache" / "mozilla" / "firefox"),
        ("chrome-mac", home / "Library" / "Caches" / "Google" / "Chrome"),
        ("firefox-mac", home / "Library" / "Caches" / "Firefox"),
        ("chrome-win", home / "AppData" / "Local" / "Google" / "Chrome"
         / "User Data" / "Default" / "Cache"),
        ("edge-win", home / "AppData" / "Local" / "Microsoft" / "Edge"
         / "User Data" / "Default" / "Cache"),
    ]
    for name, path in browser_caches:
        add(f"{name}-cache", path,
            f"{name.split('-')[0].title()} browser cache", 1.0)

    # Thumbnails / misc caches
    add("thumbnails", home / ".cache" / "thumbnails", "Thumbnail cache", 7.0)
    if IS_MACOS:
        add("user-caches-mac", home / "Library" / "Caches",
            "macOS user caches", 7.0)

    # Crash dumps / stale logs
    if IS_WINDOWS:
        add("crash-dumps", home / "AppData" / "Local" / "CrashDumps",
            "Windows crash dumps", 7.0)
        windir = Path(os.environ.get("SystemRoot", r"C:\Windows"))
        add("windows-temp", windir / "Temp",
            "Windows system temp (requires admin)", 3.0)

    return targets


class Cleaner:
    """Age-gated, allowlist-only cleaner with dry-run accounting."""

    def __init__(self, apply: bool, min_age_override: Optional[float],
                 excludes: Iterable[str]):
        self.apply = apply
        self.min_age_override = min_age_override
        self.excludes = {e.lower() for e in excludes}
        self.now = time.time()

    def _is_stale(self, path: Path, min_age_days: float) -> bool:
        age_days = (self.min_age_override
                    if self.min_age_override is not None else min_age_days)
        try:
            st = path.stat(follow_symlinks=False)
        except OSError:
            return False
        newest = max(st.st_mtime, st.st_atime, st.st_ctime)
        return (self.now - newest) >= age_days * DAY_SECONDS

    def clean_target(self, target: CleanTarget) -> CleanResult:
        result = CleanResult(target=target.name)
        for f in safe_walk(target.path):
            if not self._is_stale(f, target.min_age_days):
                continue
            try:
                size = f.stat(follow_symlinks=False).st_size
            except OSError:
                result.errors += 1
                continue
            if self.apply:
                try:
                    try:
                        f.unlink()
                    except PermissionError:
                        # read-only attribute on Windows caches
                        os.chmod(f, stat.S_IWRITE)
                        f.unlink()
                except OSError as exc:
                    LOG.debug("skip %s: %s", f, exc)
                    result.errors += 1
                    continue
            result.files_removed += 1
            result.bytes_reclaimed += size

        if self.apply:
            result.dirs_removed = self._prune_empty_dirs(target.path)
        return result

    @staticmethod
    def _prune_empty_dirs(root: Path) -> int:
        """Remove now-empty subdirectories (never the root itself)."""
        removed = 0
        for dirpath, dirnames, filenames in os.walk(root, topdown=False):
            path = Path(dirpath)
            if path == root or path.is_symlink():
                continue
            if not dirnames and not filenames:
                try:
                    path.rmdir()
                    removed += 1
                except OSError:
                    continue
            else:
                try:
                    if not any(path.iterdir()):
                        path.rmdir()
                        removed += 1
                except OSError:
                    continue
        return removed

    def run(self, targets: list[CleanTarget]) -> list[CleanResult]:
        results = []
        for target in targets:
            if target.name.lower() in self.excludes:
                LOG.info("Skipping excluded target: %s", target.name)
                continue
            LOG.info("%s %s (%s)",
                     "Cleaning" if self.apply else "Previewing",
                     target.name, target.path)
            results.append(self.clean_target(target))
        return results


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

SEVERITY_ICON = {"ok": "[ OK ]", "warn": "[WARN]", "critical": "[CRIT]"}


def print_report(report: HealthReport) -> None:
    print("=" * 70)
    print(f"  ClaudeCleaner v{__version__} — System Condition Report")
    print("=" * 70)
    print(f"  Host     : {report.hostname} (user: {report.user})")
    print(f"  Platform : {report.platform}")
    print(f"  Generated: {report.generated_at}")
    print("-" * 70)
    for f in report.findings:
        icon = SEVERITY_ICON.get(f["severity"], "[ ?? ]")
        print(f"  {icon} {f['category']:<8} {f['message']}")
        if f["recommendation"]:
            print(f"           {'':<8} -> {f['recommendation']}")
    print("-" * 70)
    print(f"  HEALTH SCORE: {report.score}/100  (grade {report.grade})")
    large = report.metrics.get("large_files") or []
    if large:
        print("-" * 70)
        print("  Largest files in user folders:")
        for item in large:
            print(f"    {human_bytes(item['bytes']):>10}  {item['path']}")
    print("=" * 70)


def print_clean_summary(results: list[CleanResult], applied: bool) -> None:
    total_bytes = sum(r.bytes_reclaimed for r in results)
    total_files = sum(r.files_removed for r in results)
    verb = "Reclaimed" if applied else "Reclaimable (dry run)"
    print("-" * 70)
    print(f"  {'Target':<20} {'Files':>8} {'Size':>12} {'Errors':>8}")
    print("-" * 70)
    for r in results:
        print(f"  {r.target:<20} {r.files_removed:>8} "
              f"{human_bytes(r.bytes_reclaimed):>12} {r.errors:>8}")
    print("-" * 70)
    print(f"  {verb}: {human_bytes(total_bytes)} across {total_files} files")
    if not applied and total_bytes:
        print("  Re-run with --apply to actually delete these files.")


def exit_code_for(report: HealthReport) -> int:
    severities = {f["severity"] for f in report.findings}
    if "critical" in severities:
        return 2
    if "warn" in severities:
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="claudecleaner",
        description="Evaluate computer condition and safely reclaim disk "
                    "space (dry-run by default).")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Enable debug logging")
    parser.add_argument("--log-file", type=Path, default=None,
                        help="Also write logs to this file (audit trail)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Evaluate system condition")
    p_check.add_argument("--large-file-mb", type=int, default=500,
                         help="Threshold for the large-file scan (default 500)")
    p_check.add_argument("--no-home-scan", action="store_true",
                         help="Skip scanning user folders for large files")
    p_check.add_argument("--json", action="store_true",
                         help="Emit JSON instead of the text report")

    p_clean = sub.add_parser("clean", help="Reclaim disk space (dry-run "
                                           "unless --apply)")
    p_clean.add_argument("--apply", action="store_true",
                         help="Actually delete files (default is dry-run)")
    p_clean.add_argument("--min-age-days", type=float, default=None,
                         help="Override per-target age gates: only delete "
                              "files untouched for this many days")
    p_clean.add_argument("--include-system-temp", action="store_true",
                         help="Also clean /tmp and /var/tmp (root only)")
    p_clean.add_argument("--exclude", action="append", default=[],
                         metavar="TARGET",
                         help="Skip a target by name (repeatable); "
                              "use --list to see names")
    p_clean.add_argument("--list", action="store_true",
                         help="List clean targets for this machine and exit")
    p_clean.add_argument("--json", action="store_true",
                         help="Emit the cleanup summary as JSON")
    p_clean.add_argument("--yes", action="store_true",
                         help="Skip the confirmation prompt with --apply")

    p_report = sub.add_parser("report",
                              help="Full JSON health report (for fleets/CI)")
    p_report.add_argument("--output", type=Path, default=None,
                          help="Write JSON to a file instead of stdout")
    return parser


def cmd_check(args: argparse.Namespace) -> int:
    evaluator = ConditionEvaluator(large_file_mb=args.large_file_mb,
                                   scan_home=not args.no_home_scan)
    report = evaluator.evaluate()
    if args.json:
        print(report.to_json())
    else:
        print_report(report)
    return exit_code_for(report)


def cmd_clean(args: argparse.Namespace) -> int:
    targets = discover_targets(include_system_temp=args.include_system_temp)
    if args.list:
        print(f"  {'Name':<20} {'Age gate':>9}  Path")
        print("-" * 70)
        for t in targets:
            print(f"  {t.name:<20} {t.min_age_days:>7.1f}d  {t.path}")
        return 0

    if args.apply and not args.yes and sys.stdin.isatty():
        answer = input("This will PERMANENTLY delete stale cache/temp files "
                       "from the listed targets. Continue? [y/N] ")
        if answer.strip().lower() not in ("y", "yes"):
            print("Aborted; nothing was deleted.")
            return 0

    cleaner = Cleaner(apply=args.apply,
                      min_age_override=args.min_age_days,
                      excludes=args.exclude)
    results = cleaner.run(targets)
    if args.json:
        print(json.dumps({
            "applied": args.apply,
            "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
            "results": [asdict(r) for r in results],
            "total_bytes": sum(r.bytes_reclaimed for r in results),
        }, indent=2))
    else:
        print_clean_summary(results, applied=args.apply)
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    report = ConditionEvaluator().evaluate()
    payload = report.to_json()
    if args.output:
        args.output.write_text(payload)
        print(f"Report written to {args.output}")
    else:
        print(payload)
    return exit_code_for(report)


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    handlers: list[logging.Handler] = [logging.StreamHandler()]
    if args.log_file:
        handlers.append(logging.FileHandler(args.log_file))
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s",
        handlers=handlers)

    dispatch = {"check": cmd_check, "clean": cmd_clean, "report": cmd_report}
    return dispatch[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
