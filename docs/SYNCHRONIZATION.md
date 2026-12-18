# Centralized synchronization manager

`sync.py` coordinates the existing NVD, KEV, news and incident discovery engines. EPSS routine enrichment uses FIRST’s daily gzip CSV. The manager uses the existing current-schema archive (schema 7) and refuses to initialize or migrate a database. After a code update that raises the schema version, restart `server.py` once: it migrates the archive after a verified backup, and scheduled runs resume on their next check. All commands below are local operator commands.

## Commands and intervals

```powershell
py -3 sync.py status
py -3 sync.py run --job nvd --job kev
py -3 sync.py run --job epss
py -3 sync.py run --job news
py -3 sync.py run --job incidents --incident-provider MSRC
py -3 sync.py run --job health --job backup --backup-keep 7
py -3 sync.py due --interval news=45 --interval backup=2880
py -3 sync.py run --job history --start 2024-01-01 --end 2024-01-31 --max-pages 5
```

`run` executes the selected jobs once regardless of elapsed intervals. `due` checks the persistent journal and runs only jobs whose intervals have elapsed. Repeated `--job` selects a subset in the specified order. Both commands select all standard jobs when no job is given. `--interval JOB=0` excludes a job from `due`; explicit `run` still works. The first `due` pass has no manager history and runs the selected enabled jobs.

| Job | Default minutes | Operation |
|---|---:|---|
| `nvd` | 120 | One incremental window per pass, with the existing five-minute cursor overlap and per-request pacing. The first pass without a checkpoint uses a seven-day publication window. Set `--initial-days 1–30` to change it. |
| `kev` | 360 | Validated replacement of the CISA KEV catalog, with CISA’s published catalog mirror retained. |
| `kev-details` | 1440 | Full NVD records for every CVE NVD marks as listed in CISA KEV (`hasKev`), so exploited CVEs older than the import window are complete. |
| `epss` | 1440 | One bounded gzip download per normal pass, joined to existing CVE IDs. Transient errors can trigger bounded retries. |
| `news` | 30 | Enabled public feeds, with conditional requests where supported and independent provider outcomes. |
| `incidents` | 360 | Advisory discovery for configured providers. Candidates remain subject to review and explicit publication. |
| `health` | 1440 | Read-only SQLite quick check, schema version and foreign-key check. |
| `backup` | 1440 | SQLite Backup API snapshot verified for version, counts, quick check, integrity and foreign keys. Default retention is the latest seven manager snapshots. |
| `history` | Disabled | Opt in with an inclusive range and page cap. Each committed page advances the existing SQLite cursor. |

A failed or partial job is retried sooner than its interval: after 15 minutes, then 30, 60 and so on, never later than the job's normal interval. A successful run resets the backoff.

The scheduler enforces minimum intervals of 120 minutes for NVD and history, 1,440 for EPSS, 30 for news, and 60 for KEV and discovery. History requires both `--job history` and a positive `--interval history=MINUTES` to run through `due`. Rerun the same range to resume. `--backup-keep` accepts 1–100. Set `TC_BACKUP_DIR` to a directory with enough capacity for a new snapshot before retention prunes older ones. Retention covers only the manager’s per-archive backup filenames and leaves migration backups separate.

Scheduled EPSS keeps the score date in the file header and the supplied score and percentile for each matched CVE. It validates the complete file before committing a transaction. A missing row leaves any prior dated score available and an unscored CVE remains unknown. The manager stores the latest accepted snapshot date in FIRST EPSS’s existing source cursor. `sync.py --epss-only --limit 100` retains the small-batch lookup API path, limited to 500 IDs per command. [FIRST EPSS data documentation](https://www.first.org/epss/data.html)

## Status, safety and recovery

- The manager writes JSON events to stdout or to `--log-file`. Under `pythonw.exe`, events with no configured output stream, including argument errors and failures opening the configured log, go to `<database>.sync-fallback.jsonl` beside the archive. Unexpected exceptions include the exception type and stack locations. Credentials, response bodies, request headers and exception text stay out of manager logs. The legacy `incident_admin.py discover` also logs its outcomes to the fallback file under `pythonw.exe`.
- `status` returns the last run per job, with its start, finish, last full success, counts and provider outcomes where applicable. A running news or incident job records `active_provider` before contacting it. Check the scheduler state and the log together when diagnosing a running journal entry. `job_recovered` means a later process acquired the archive lock after an unfinished attempt and reports the prior active provider when available.
- Network retries are per request, with exponential backoff and a fixed attempt limit. Both integer and HTTP-date `Retry-After` values are honored. Longer pauses persist in SQLite so later invocations defer the affected provider. HTTP 403 is reported without retries. CISA advisory and CISA RSS discovery have no alternate access path. KEV’s existing public mirror is for the catalog only. [CISA KEV mirror](https://github.com/cisagov/kev-data)
- News and incident HTTP attempts use a 12-second socket timeout and a 15-second total wait per attempt, covering multi-address connection attempts and slow response bodies. Transient errors can be retried up to three attempts total. If the total deadline expires, the manager moves on without starting another attempt for that provider. An in-flight OS call may finish in the background. It has no database access, and its result is discarded. The provider keeps its last committed data and validators.
- A pass reports `partial` when some attempted providers succeed and others fail. `finished_at` records the end of that pass, and `last_success` advances only when all attempted providers succeed. Deliberately excluded providers are recorded as skipped. To exclude known blocked incident endpoints, pass `--incident-provider` once per provider to poll.
- Current commands and the protected backend sync/discovery paths share an OS lock beside the canonical archive path. Keep the `*.sync.lock` file in place. Use one local filesystem path for the archive, with no distinct hard links or network shares. Old processes started from earlier code must be shut down before activating the new manager, as they do not participate in this lock.
- Ctrl+C cancels an interactive run. The manager records interruptions, releases its lock, and resumes from committed cursors on restart. An abrupt termination may leave a `running` journal entry until the next pass acquires the lock. Completed pages and already-committed provider writes are retained. Incident provider results and validators commit in the same SQLite transaction as candidate changes.
- `due` returns exit 0 when nothing is due or another process owns the lock. Forced `run` returns 2 on lock contention. Failed, partial and offline-skipped selections return 1. An interruption returns 130. `TC_OFFLINE=1` keeps provider jobs offline while health and backup remain available.
- Restrict write permissions on the archive directory, journal, lock, settings, backup directory and log files to trusted operators. Keep `NVD_API_KEY` in the task account’s environment if needed. Keep `TC_ADMIN_TOKEN` on the server. The scheduler invokes only local CLI code and needs no HTTP administrator token.

## Opt-in Windows Task Scheduler setup

Restart any local frontend-serving Python process with `py -3 server.py --no-sync` if Task Scheduler will own recurring work. Use the same `TC_DB` path for the server and the task. The server’s default background loop remains available for NVD, KEV and EPSS, with the same journal and lock.

Run the following from the repository directory as the intended non-elevated task account. The action invokes Python directly. It uses the repository’s local archive by default. For a custom archive or backup directory, configure `TC_DB` and `TC_BACKUP_DIR` in the task account’s environment before signing in. A variable set only in the current PowerShell session is unavailable to future task processes.

```powershell
$repo = (Get-Location).Path
$consolePython = (& py -3 -c 'import sys; print(sys.executable)').Trim()
$python = Join-Path (Split-Path $consolePython) 'pythonw.exe'
$entry = Join-Path $repo 'sync.py'
$log = Join-Path $repo 'data\sync-manager.jsonl'
$taskName = 'ThreatChronicle Synchronization'
$arguments = '"{0}" --log-file "{1}" due --interval news=30 --interval backup=1440 --backup-keep 7' -f $entry, $log
$action = New-ScheduledTaskAction -Execute $python -Argument $arguments -WorkingDirectory $repo
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Minutes 5)
$principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 2)
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings
```

Registration opts in to the first due pass at the trigger time. The five-minute trigger checks due work while the account is logged in, regardless of whether the frontend is open. To adjust intervals or choose jobs, rebuild `$action` with the desired arguments and apply it with `Set-ScheduledTask -TaskName $taskName -Action $action`. Review the exit code with `Get-ScheduledTaskInfo -TaskName 'ThreatChronicle Synchronization'`, inspect the JSON Lines log, and rotate it as needed. Scheduler operational history, when available, can help establish how an earlier process exited. [Microsoft Task Scheduler repetition](https://learn.microsoft.com/en-us/windows/win32/taskschd/repetitionpattern-duration)

Disable future runs or remove the task with these commands. Let an active run finish before removing it. `Stop-ScheduledTask` is available if an immediate stop is necessary. The next manager invocation can recover its last committed checkpoint.

```powershell
Disable-ScheduledTask -TaskName 'ThreatChronicle Synchronization'
Unregister-ScheduledTask -TaskName 'ThreatChronicle Synchronization' -Confirm:$false
```

The same Python command can also run from an operator terminal. The integration is local and opt-in. A machine that is shut down or an interactive task account that is signed out cannot run this schedule.

## Stabilization verification — 15 December 2026

The registered task used `pythonw.exe`, a five-minute due check, battery execution and `IgnoreNew`. Its 13:01 IST run took 148 seconds to record a CERT-In connection failure, then completed incident discovery as `partial` at 13:04:23 with exit code 1. CISA advisory discovery and CISA RSS were excluded by the task action. Earlier unfinished attempts left stale journal rows. Task Scheduler operational history was disabled, so the exit mechanism for those attempts could not be established. The latest news pass inspected during diagnosis recorded network retrieval failures for CERT-EU and KrebsOnSecurity, with both providers' previous successes and stored headlines retained.

One controlled incident pass used the registered `pythonw.exe`, the same four incident providers and an isolated archive snapshot. The supervisor held the production archive's synchronization lock throughout. The pass finished in 58 seconds with status `partial` and exit code 1. CERT-In reached its 15-second deadline, CERT-EU timed out after retries, and MSRC and Microsoft Threat Intelligence both succeeded with zero candidates returned from their existing checkpoints. Both CISA endpoints stayed excluded. The verification wrote its provider state and journal to the isolated copy.
