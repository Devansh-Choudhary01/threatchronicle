"""Shared job dispatcher, scheduling journal and database maintenance."""
import hashlib
import json
import os
import sqlite3
from contextlib import closing
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile

import epss_bulk
import history
import incident_providers
import intelligence as intel
import news_archive
import threat_map
from sync_runtime import emit, error_fields

INTERVALS = {'nvd': 120, 'kev': 360, 'kev-details': 1440, 'epss': 1440, 'news': 30, 'incidents': 360,
             'threatmap': 60, 'health': 1440, 'backup': 1440, 'history': 0}
DEFAULT_JOBS = tuple(job for job, minutes in INTERVALS.items() if minutes)
VULNERABILITY_JOBS = ('kev', 'kev-details', 'nvd', 'epss')
NETWORK_JOBS = {*VULNERABILITY_JOBS, 'news', 'incidents', 'history', 'threatmap'}
INCIDENT_PROVIDERS = ('CISA', *incident_providers.FEEDS)
SOURCE_NAMES = {'nvd': 'NVD', 'kev': 'CISA KEV', 'epss': 'FIRST EPSS'}


class ArchiveUnavailable(RuntimeError):
    """The manager can only use an existing current-schema archive."""


@dataclass
class Options:
    intervals: dict = field(default_factory=INTERVALS.copy)
    days: int = 7
    retention: int = 7
    history_range: tuple[date, date] | None = None
    history_pages: int = 5
    incident_providers: tuple = INCIDENT_PROVIDERS


def journal_path():
    database = intel.DB.resolve()
    return database.with_name(database.name + '.sync.json')


def read_journal():
    try:
        journal = json.loads(journal_path().read_text(encoding='utf-8'))
    except FileNotFoundError:
        return {}
    if not isinstance(journal, dict) or any(not isinstance(row, dict) for row in journal.values()):
        raise ValueError('Invalid synchronization journal')
    return journal


def save_journal(journal):
    path = journal_path()
    with NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent,
                            prefix=path.name + '.', suffix='.tmp', delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(journal, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            stream.close()
            temporary.unlink(missing_ok=True)
            raise
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


RETRY_MINUTES = 15


def retry_minutes(row, minutes):
    """A failed or partial run retries soon (15, 30, 60... minutes), never later than its interval."""
    if row.get('status') not in ('failed', 'partial'):
        return minutes
    failures = max(1, int(row.get('failures') or 1))
    return min(minutes, RETRY_MINUTES * 2 ** min(failures - 1, 8))


def is_due(row, minutes, now, scope=None):
    if not minutes:
        return False
    if not row or row.get('scope') != scope or row.get('status') in ('running', 'interrupted'):
        return True
    return datetime.fromisoformat(row['finished_at']) + timedelta(minutes=retry_minutes(row, minutes)) <= now


def read_database():
    return sqlite3.connect(intel.DB.resolve().as_uri() + '?mode=ro', uri=True, timeout=30)


def require_archive():
    if not intel.DB.is_file():
        raise ArchiveUnavailable()
    with closing(read_database()) as db:
        if db.execute('PRAGMA user_version').fetchone()[0] != intel.SCHEMA_VERSION:
            raise ArchiveUnavailable()


def health_check():
    with closing(read_database()) as db:
        db.execute('BEGIN')
        if db.execute('PRAGMA quick_check').fetchall() != [('ok',)] or db.execute('PRAGMA foreign_key_check').fetchone():
            raise RuntimeError('SQLite health check failed')
        return {'schema_version': db.execute('PRAGMA user_version').fetchone()[0]}


def backup(retention):
    database = intel.DB.resolve()
    directory = Path(os.getenv('TC_BACKUP_DIR', '').strip() or database.parent / 'backups').expanduser()
    directory.mkdir(parents=True, exist_ok=True)
    identity = hashlib.sha256(os.fsencode(os.path.normcase(str(database)))).hexdigest()[:16]
    prefix = f'tc-sync-{identity}-'
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    path = directory / (prefix + stamp + '.sqlite3')
    with NamedTemporaryFile(dir=directory, prefix=prefix, suffix='.partial', delete=False) as stream:
        temporary = Path(stream.name)
    try:
        with closing(read_database()) as source, closing(sqlite3.connect(temporary)) as destination:
            source.execute('BEGIN')
            version = source.execute('PRAGMA user_version').fetchone()[0]
            counts = intel._table_counts(source)
            source.backup(destination, pages=128, progress=lambda *_: intel.check_stop())
        intel.verify_migration_backup(temporary, version, counts)
        with closing(sqlite3.connect(temporary.resolve().as_uri() + '?mode=ro', uri=True)) as db:
            if db.execute('PRAGMA foreign_key_check').fetchone():
                raise RuntimeError('SQLite backup failed foreign-key check')
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
    previous = sorted(directory.glob(prefix + '*.sqlite3'), reverse=True)
    for old in previous[retention:]:
        old.unlink()
    return {'retained': min(len(previous), retention), 'schema_version': version}


def _provider_results(job, options, progress):
    providers = tuple(news_archive.PROVIDER_BY_ID) if job == 'news' else INCIDENT_PROVIDERS
    for name in providers:
        intel.check_stop()
        if job == 'incidents' and name not in options.incident_providers:
            progress({'provider': name, 'status': 'skipped'})
            continue
        if job == 'incidents' or news_archive.PROVIDER_BY_ID[name].enabled:
            progress({'provider': name, 'status': 'running'})
        try:
            if job == 'news':
                result = news_archive.sync_provider(name)
            else:
                provider = (incident_providers.CisaAdvisoryProvider() if name == 'CISA'
                            else incident_providers.FeedProvider(name))
                result = incident_providers.discover(provider)
            entry = {'provider': name, 'status': result['status']}
            entry.update({key: result[key] for key in ('read', 'added', 'revised', 'duplicates', 'discovered')
                          if key in result})
            if result['status'] == 'failed':
                # The adapter owns diagnostics. Forward only its fixed HTTP code.
                reason = result.get('reason', '')
                code = reason.removeprefix('HTTP ')
                safe = ('Request timed out', 'HTTP request deadline exceeded', 'Network retrieval failed',
                        'Provider Retry-After is still active.')
                http_code = reason.startswith('HTTP ') and code.isascii() and code.isdigit() and len(code) == 3
                entry['detail'] = reason if reason in safe or http_code else 'See provider status.'
        except Exception as exc:
            entry = {'provider': name, 'status': 'failed', 'detail': intel.source_error(exc)}
            if not isinstance(exc, (OSError, ValueError)):
                entry.update(error_fields(exc))
        progress(entry)


def _dispatch(job, options, progress):
    if job in ('news', 'incidents'):
        _provider_results(job, options, progress)
        return {}
    if job == 'nvd':
        return {'processed': intel.sync_nvd(options.days, max_windows=1)}
    if job == 'kev':
        return {'processed': intel.sync_kev()}
    if job == 'kev-details':
        return {'processed': intel.sync_kev_details()}
    if job == 'epss':
        return epss_bulk.sync_bulk()
    if job == 'threatmap':
        # Each external source keeps its own refresh interval inside the threat-map snapshot.
        results = threat_map.refresh()
        for source, outcome in results.items():
            progress({'provider': threat_map.SOURCES[source]['name'],
                      'status': outcome if outcome in ('ok', 'failed') else 'skipped'})
        return results
    if job == 'health':
        return health_check()
    if job == 'backup':
        return backup(options.retention)
    result = history.import_range(*options.history_range, max_pages=options.history_pages,
                                  report=lambda detail: progress({'checkpoint': detail}))
    return {key: result[key] for key in ('start', 'end', 'window', 'offset', 'processed', 'completed')}


def run_jobs(jobs, options=None, *, due=False, stop=None, report=emit, acquired=lambda: None):
    options = options or Options()
    jobs = tuple(jobs)
    if any(job not in INTERVALS for job in jobs) or ('history' in jobs and not options.history_range):
        raise ValueError('Select a valid job and specify a range for history')
    if not 1 <= options.retention <= 100:
        raise ValueError('Backup retention must be between 1 and 100')
    with intel.sync_guard(stop):
        require_archive()
        journal = read_journal()
        acquired()
        results = {}
        for job in dict.fromkeys(jobs):
            intel.check_stop()
            scope = [day.isoformat() for day in options.history_range] if job == 'history' else None
            previous = journal.get(job, {})
            if due and not is_due(previous, options.intervals[job], datetime.now(timezone.utc), scope):
                continue
            if os.getenv('TC_OFFLINE') == '1' and job in NETWORK_JOBS:
                report({'event': 'job_skipped', 'job': job, 'detail': 'Offline mode'})
                results[job] = 'skipped'
                continue
            if previous.get('status') == 'running':
                report({'event': 'job_recovered', 'job': job, 'started_at': previous['started_at'],
                        'active_provider': previous.get('active_provider')})
            row = journal[job] = {'status': 'running', 'started_at': intel.now(), 'scope': scope,
                                  'last_success': previous.get('last_success'), 'providers': [], 'pages': 0}
            save_journal(journal)
            report({'event': 'job_started', 'job': job})

            def progress(entry):
                if 'provider' in entry:
                    if entry['status'] == 'running':
                        row['active_provider'] = entry['provider']
                    else:
                        row.pop('active_provider', None)
                        row['providers'].append(entry)
                else:
                    row['pages'] += 1
                    row['checkpoint'] = entry['checkpoint']
                save_journal(journal)
                event = 'provider_started' if entry.get('status') == 'running' else 'progress'
                report({'event': event, 'job': job, **entry})

            status = 'failed'
            try:
                row['result'] = _dispatch(job, options, progress)
                attempted = [item for item in row['providers'] if item['status'] != 'skipped']
                failed = sum(item['status'] == 'failed' for item in attempted)
                status = ('skipped' if row['providers'] and not attempted
                          else 'failed' if failed and failed == len(attempted) else 'partial' if failed
                          else 'paused' if job == 'history' and not row['result']['completed'] else 'ok')
            except KeyboardInterrupt:
                status = 'interrupted'
                raise
            except Exception as exc:
                row.update(error_fields(exc))
                if job == 'health':
                    row['detail'] = 'SQLite health check failed.'
                elif job == 'backup':
                    row['detail'] = 'SQLite backup creation, verification or retention failed.'
                else:
                    row['detail'] = intel.source_error(exc)
                if job in SOURCE_NAMES:
                    try:
                        intel.state(SOURCE_NAMES[job], 'error', row['detail'])
                    except Exception as state_error:
                        row['state_error'] = error_fields(state_error)
            finally:
                row.update(status=status, finished_at=intel.now())
                row['failures'] = (int(previous.get('failures') or 0) + 1
                                   if status in ('failed', 'partial') else 0)
                if status == 'ok':
                    row['last_success'] = row['finished_at']
                save_journal(journal)
                report({'event': 'job_finished', 'job': job, **row})
            results[job] = status
        return results
