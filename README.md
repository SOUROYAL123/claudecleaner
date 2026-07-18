# claudecleaner

An advanced, cross-platform (Windows / macOS / Linux) Python tool that
**evaluates your computer's condition** and **safely reclaims disk space**
so the machine keeps running smoothly.

Single file, standard library only — no installation required.
If [`psutil`](https://pypi.org/project/psutil/) happens to be installed it is
used automatically for richer CPU/memory/process metrics, but it is optional.

## Quick start

```bash
# 1. Evaluate the machine's condition (scored 0-100 with recommendations)
python3 claudecleaner.py check

# 2. Preview what cleanup would reclaim — DRY RUN, nothing is deleted
python3 claudecleaner.py clean

# 3. Actually reclaim the space (asks for confirmation)
python3 claudecleaner.py clean --apply
```

## Commands

### `check` — system condition report

Evaluates CPU load, memory pressure, disk usage per drive, uptime,
temp-directory bloat, and unusually large files in your user folders,
then prints a health score (0–100, graded A–F) with recommendations.

```bash
python3 claudecleaner.py check                 # human-readable report
python3 claudecleaner.py check --json          # machine-readable
python3 claudecleaner.py check --large-file-mb 1000   # raise large-file bar
python3 claudecleaner.py check --no-home-scan  # skip user-folder scan
```

Exit codes: `0` healthy · `1` warnings · `2` critical — handy for scripting
and fleet monitoring.

### `clean` — enterprise-safe cleanup

Cleans **only an allowlist of regenerable cache/temp locations** for your
platform — user temp, pip/npm/yarn/uv caches, browser *caches* (never
cookies, history, or profiles), thumbnail caches, crash dumps. User
documents and application data are never touched.

```bash
python3 claudecleaner.py clean --list           # show targets on this machine
python3 claudecleaner.py clean                  # dry run (default)
python3 claudecleaner.py clean --apply          # delete, with confirmation
python3 claudecleaner.py clean --apply --yes    # unattended (automation)
python3 claudecleaner.py clean --exclude npm-cache   # skip a target
python3 claudecleaner.py clean --min-age-days 7      # stricter age gate
python3 claudecleaner.py clean --include-system-temp # /tmp, /var/tmp (root)
python3 claudecleaner.py clean --json                # audit-friendly summary
```

Safety model:

- **Dry-run by default** — `--apply` is required to delete anything, and an
  interactive confirmation is asked unless `--yes` is given.
- **Age-gated** — a file is only removed when *all* of its timestamps
  (modified, accessed, changed/created) are older than the target's age
  gate, so freshly created or extracted files are never purged even if
  they carry old modification dates.
- **Symlinks are never followed**, so a link inside a cache can't reach
  data outside it.
- Per-target accounting (files, bytes, errors) is printed and available
  as JSON; add `--log-file cleaner.log` for an audit trail.

### `report` — JSON health report for fleets / CI

```bash
python3 claudecleaner.py report                    # JSON to stdout
python3 claudecleaner.py report --output health.json
```

Same exit codes as `check`, so it can gate scheduled jobs
(e.g. alert when any machine reports `2`).

## Scheduling (enterprise)

- **Linux/macOS cron:** `0 3 * * * python3 /opt/claudecleaner/claudecleaner.py clean --apply --yes --log-file /var/log/claudecleaner.log`
- **Windows Task Scheduler:** run `python claudecleaner.py clean --apply --yes`
  daily; use `report --output \\share\health\%COMPUTERNAME%.json` to collect
  fleet health centrally.

## Requirements

- Python 3.9+
- Optional: `pip install psutil` for CPU %, per-process memory, and boot time
  on every platform.
