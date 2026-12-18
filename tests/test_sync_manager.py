import gzip
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import closing, redirect_stdout
from datetime import date, datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError, URLError

import epss_bulk
import incident_admin
import incident_archive
import incident_providers
import intelligence as intel
import news_archive
import server
import sync
import sync_manager as manager
import sync_runtime
from test_intelligence import fixture


class SyncManagerTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.database = self.root / 'manager-test.sqlite3'
        self.backups = self.root / 'backups'
        self.enterContext(patch.dict(os.environ, {'TC_ENV': 'test', 'TC_DB': str(self.database),
            'TC_BACKUP_DIR': str(self.backups), 'TC_OFFLINE': '0', 'NVD_API_KEY': ''}))
        self.enterContext(patch.object(intel, 'DB', self.database))
        # Any unexpected HTTP access in a manager test must fail locally.
        for module in (intel, epss_bulk, incident_providers):
            self.enterContext(patch.object(module, 'urlopen', side_effect=AssertionError('Unexpected HTTP request')))
        self.enterContext(patch.object(news_archive, '_open_feed', side_effect=AssertionError('Unexpected news request')))
        with intel.connect():
            pass
        self.events = []

    def run_jobs(self, *jobs, **kwargs):
        return manager.run_jobs(jobs, report=self.events.append, **kwargs)

    def test_cli_job_selection_and_interval_configuration(self):
        with redirect_stdout(io.StringIO()), patch.object(manager, 'run_jobs', return_value={}) as run:
            self.assertEqual(sync.main(['due', '--job', 'kev', '--job', 'news', '--interval', 'news=45']), 0)
        jobs, options = run.call_args.args
        self.assertEqual(jobs, ['kev', 'news'])
        self.assertEqual(options.intervals['news'], 45)
        self.assertNotIn('history', manager.DEFAULT_JOBS)
        with self.assertRaises(ValueError):
            self.run_jobs('history')

    def test_due_jobs_use_persisted_finish_time_and_can_be_disabled(self):
        options = manager.Options()
        with patch.object(intel, 'sync_kev', return_value=0) as kev:
            self.assertEqual(self.run_jobs('kev', due=True, options=options), {'kev': 'ok'})
            self.assertEqual(self.run_jobs('kev', due=True, options=options), {})
            self.assertEqual(kev.call_count, 1)
            journal = manager.read_journal()
            journal['kev']['finished_at'] = (datetime.now(timezone.utc)-timedelta(hours=7)).isoformat()
            manager.save_journal(journal)
            self.assertEqual(self.run_jobs('kev', due=True, options=options), {'kev': 'ok'})
            options.intervals['kev'] = 0
            self.assertEqual(self.run_jobs('kev', due=True, options=options), {})
            self.assertEqual(kev.call_count, 2)

    def test_failed_jobs_retry_with_backoff_instead_of_waiting_a_full_interval(self):
        options = manager.Options()
        with patch.object(intel, 'sync_kev', side_effect=[URLError('down'), URLError('down'), 0]) as kev:
            self.assertEqual(self.run_jobs('kev', due=True, options=options), {'kev': 'failed'})
            self.assertEqual(manager.read_journal()['kev']['failures'], 1)
            self.assertEqual(self.run_jobs('kev', due=True, options=options), {})
            journal = manager.read_journal()
            journal['kev']['finished_at'] = (datetime.now(timezone.utc)-timedelta(minutes=16)).isoformat()
            manager.save_journal(journal)
            self.assertEqual(self.run_jobs('kev', due=True, options=options), {'kev': 'failed'})
            self.assertEqual(manager.read_journal()['kev']['failures'], 2)
            journal = manager.read_journal()
            journal['kev']['finished_at'] = (datetime.now(timezone.utc)-timedelta(minutes=16)).isoformat()
            manager.save_journal(journal)
            self.assertEqual(self.run_jobs('kev', due=True, options=options), {}, 'second retry waits 30 minutes')
            journal['kev']['finished_at'] = (datetime.now(timezone.utc)-timedelta(minutes=31)).isoformat()
            manager.save_journal(journal)
            self.assertEqual(self.run_jobs('kev', due=True, options=options), {'kev': 'ok'})
            self.assertEqual(manager.read_journal()['kev']['failures'], 0)
            self.assertEqual(kev.call_count, 3)
        row = {'status': 'failed', 'failures': 30}
        self.assertEqual(manager.retry_minutes(row, 360), 360)
        self.assertEqual(manager.retry_minutes({'status': 'ok'}, 360), 360)

    def test_kev_details_requests_nvd_kev_flag_and_saves_every_page(self):
        record = fixture()
        second = json.loads(json.dumps(record))
        second['cve']['id'] = 'CVE-2099-0002'
        pages = [{'startIndex': 0, 'totalResults': 2, 'vulnerabilities': [record]},
                 {'startIndex': 1, 'totalResults': 2, 'vulnerabilities': [second]}]
        urls = []
        def fake_get_json(url, headers=None):
            urls.append(url)
            return pages[len(urls) - 1]
        with patch.object(intel, 'get_json', side_effect=fake_get_json), patch.object(intel, 'wait'):
            self.assertEqual(self.run_jobs('kev-details'), {'kev-details': 'ok'})
        self.assertTrue(all('?hasKev&resultsPerPage=2000&startIndex=' in url for url in urls), urls)
        self.assertEqual([url.rsplit('=', 1)[1] for url in urls], ['0', '1'])
        with intel.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM cves WHERE id IN (?,?)",
                                        (record['cve']['id'], 'CVE-2099-0002')).fetchone()[0], 2)
        self.assertIn('kev-details', manager.VULNERABILITY_JOBS)

    def test_offline_skips_network_and_old_archive_is_never_migrated(self):
        with patch.dict(os.environ, {'TC_OFFLINE':'1'}), patch.object(intel, 'sync_kev') as kev:
            self.assertEqual(self.run_jobs('kev', 'health'), {'kev':'skipped', 'health':'ok'})
            kev.assert_not_called()
        with closing(sqlite3.connect(self.database)) as db:
            db.execute('PRAGMA user_version=5')
        with self.assertRaises(manager.ArchiveUnavailable):
            self.run_jobs('health')
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute('PRAGMA user_version').fetchone()[0], 5)

    def test_cross_process_lock_and_http_worker_refuse_overlap(self):
        child = subprocess.Popen([sys.executable, '-u', '-c',
            'import intelligence as i, sys\nwith i.sync_guard():\n print("ready", flush=True)\n sys.stdin.readline()'],
            cwd=intel.ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            ready = []
            reader = threading.Thread(target=lambda: ready.append(child.stdout.readline().strip()), daemon=True)
            reader.start()
            reader.join(timeout=10)
            self.assertEqual(ready, ['ready'])
            with self.assertRaises(intel.SyncBusy):
                self.run_jobs('health')
            self.assertEqual(server.start_sync(threading.Event()), 'already running')
            self.assertEqual(manager.read_journal(), {})
            child.kill()
            child.wait(timeout=10)
            self.assertEqual(self.run_jobs('health'), {'health': 'ok'})
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=10)
            for stream in (child.stdin, child.stdout, child.stderr):
                stream.close()

    def test_provider_failure_and_log_redaction_leave_other_jobs_available(self):
        intel.state('NVD', 'ok', 'previous', '2025-01-01T00:00:00+00:00')
        with patch.object(intel, 'sync_nvd', side_effect=RuntimeError('apiKey=PRIVATE-SENTINEL')), \
                patch.object(intel, 'sync_kev', return_value=1):
            self.assertEqual(self.run_jobs('nvd', 'kev'), {'nvd': 'failed', 'kev': 'ok'})
        self.assertNotIn('PRIVATE-SENTINEL', json.dumps(self.events) + manager.journal_path().read_text())
        with intel.connect() as db:
            status = db.execute("SELECT status,last_success,cursor FROM sources WHERE name='NVD'").fetchone()
            self.assertEqual(status['status'], 'error')
            self.assertIsNotNone(status['last_success'])
            self.assertEqual(status['cursor'], '2025-01-01T00:00:00+00:00')

    def test_incident_provider_403_is_not_retried_and_other_provider_stores_only_candidates(self):
        options = manager.Options(incident_providers=('CISA', 'MSRC'))
        blocked = HTTPError('https://example.invalid/', 403, 'credential-free forbidden', {}, None)
        candidate = {'source_url': 'https://www.microsoft.com/example', 'source_title': 'Fixture',
                     'published_at': None}
        with patch.object(incident_providers.CisaAdvisoryProvider, 'fetch', side_effect=blocked) as cisa, \
                patch.object(incident_providers.FeedProvider, 'fetch', return_value=[candidate]) as feed:
            self.assertEqual(self.run_jobs('incidents', options=options), {'incidents': 'partial'})
        self.assertEqual(cisa.call_count, 1)
        self.assertEqual(feed.call_count, 1)
        self.assertEqual(len(incident_archive.list_candidates()), 1)
        self.assertEqual(incident_archive.incident_coverage()['published'], 0)
        providers = {row['provider']:row['status'] for row in manager.read_journal()['incidents']['providers']}
        self.assertEqual((providers['CISA'], providers['MSRC'], providers['CISA RSS']), ('failed', 'ok', 'skipped'))

    def test_disabled_news_providers_never_fetch(self):
        disabled = {provider.id for provider in news_archive.PROVIDERS if not provider.enabled}
        empty_feed = b'<rss version="2.0"><channel><title>Fixture</title></channel></rss>'
        with patch.object(news_archive, '_open_feed', side_effect=lambda *_: Feed(empty_feed)) as fetch:
            self.run_jobs('news')
        attempted = {call.args[1].id for call in fetch.call_args_list}
        self.assertEqual(attempted, set(news_archive.ACTIVE_PROVIDER_IDS))
        entries = manager.read_journal()['news']['providers']
        self.assertEqual({row['provider'] for row in entries if row['status']=='skipped'}, disabled)

    def test_incident_deadline_continues_and_keeps_committed_checkpoint(self):
        old = {'etag': 'prior', 'sha256': 'prior-digest'}
        incident_archive.record_provider_run('CERT-In', intel.now(), checkpoint=old)
        manager.save_journal({'incidents': {'status': 'running', 'started_at': intel.now(),
                                           'active_provider': 'CERT-In'}})
        released = threading.Event()

        def fetch(request, **_):
            if request.full_url == incident_providers.FEEDS['CERT-In'][0]:
                released.wait(5)
                raise AssertionError('late result')
            raise HTTPError(request.full_url, 304, 'unchanged', {}, None)

        incident_archive.record_provider_run('MSRC', intel.now(), checkpoint=old)
        try:
            with patch.object(incident_providers, 'urlopen', side_effect=fetch) as opener, \
                    patch.object(incident_providers, 'REQUEST_DEADLINE', 0.1):
                results = self.run_jobs('incidents', 'health', due=True,
                    options=manager.Options(incident_providers=('CERT-In', 'MSRC')))
            self.assertEqual(results, {'incidents': 'partial', 'health': 'ok'})
            self.assertEqual(opener.call_count, 2)
            row = manager.read_journal()['incidents']
            self.assertIsNone(row['last_success'])
            self.assertNotIn('active_provider', row)
            self.assertEqual([entry['detail'] for entry in row['providers'] if entry['status']=='failed'],
                             ['Provider exceeded the HTTP request deadline.'])
            self.assertEqual(self.events[0]['active_provider'], 'CERT-In')
            with intel.connect() as db:
                checkpoints = db.execute("SELECT detail FROM incident_provider_runs WHERE status='ok'").fetchall()
                self.assertEqual([json.loads(d[0])['checkpoint'] for d in checkpoints], [old, old, old])
        finally:
            released.set()

    def test_news_wrapped_timeout_and_unexpected_error_allow_later_providers(self):
        with patch.object(intel, 'wait'), patch.object(news_archive, '_open_feed',
                side_effect=URLError(TimeoutError('private message'))) as fetch:
            result = news_archive.sync_provider('cert-eu')
        self.assertEqual(result['reason'], 'Request timed out')
        self.assertEqual(fetch.call_count, news_archive.MAX_RETRIES + 1)
        with patch.object(news_archive, 'sync_provider', side_effect=[RuntimeError(), {'status': 'success'}]):
            with patch.object(news_archive, 'ACTIVE_PROVIDER_IDS', ('cert-eu', 'krebs')):
                self.assertEqual(news_archive.sync_news()['failed'], 1)

    def test_headless_errors_are_logged_without_exception_text(self):
        configured = self.root / 'explicit.jsonl'
        fallback = self.database.with_name(self.database.name + '.sync-fallback.jsonl')
        private = RuntimeError('PRIVATE-SENTINEL')
        with patch.object(sys, 'stdout', None), patch.object(sys, 'stderr', None), \
                patch.object(manager, 'run_jobs', side_effect=private):
            self.assertEqual(sync.main(['--log-file', str(configured), 'run', '--job', 'health']), 1)
            self.assertEqual(sync.main(['run', '--job', 'health']), 1)
            with patch.object(sys, 'argv', ['sync.py', '--invalid']):
                self.assertEqual(sync.entrypoint(), 2)
            with patch.object(incident_admin, 'discover', side_effect=[private, {'provider': 'MSRC', 'status': 'ok'}]):
                self.assertEqual(incident_admin.discover_sources(['CERT-In', 'MSRC']), 1)
        for path in (configured, fallback):
            text = path.read_text()
            self.assertNotIn('PRIVATE-SENTINEL', text)
            record = json.loads(text.splitlines()[0])
            self.assertEqual(record['error_type'], 'RuntimeError')
            self.assertTrue(record['frames'])
        events = [json.loads(line) for line in fallback.read_text().splitlines()]
        self.assertEqual(events[1]['event'], 'arguments_invalid')
        self.assertEqual([entry['status'] for entry in events[2:]], ['failed', 'ok'])

    def test_retry_bounds_date_header_and_persisted_cooldown(self):
        temporary_failure = HTTPError('https://example.invalid/', 503, 'temporary', {}, None)
        with patch.object(intel, 'wait') as wait, patch.object(intel, 'get_json', side_effect=[
            temporary_failure, temporary_failure, {'ok': True}
        ]) as fetch:
            self.assertEqual(intel.get_json_retry('https://example.invalid/feed'), {'ok': True})
        self.assertEqual(fetch.call_count, 3)
        self.assertEqual([call.args[0] for call in wait.call_args_list], [1, 2])
        retry_time = datetime.now(timezone.utc)+timedelta(minutes=20)
        long_wait = HTTPError('https://example.invalid/private', 429, 'limited',
                              {'Retry-After': format_datetime(retry_time, usegmt=True)}, None)
        with patch.object(intel, 'wait') as wait, patch.object(intel, 'get_json', side_effect=long_wait) as fetch:
            with self.assertRaises(HTTPError):
                intel.get_json_retry('https://example.invalid/feed')
            with self.assertRaises(intel.RetryDeferred):
                intel.get_json_retry('https://example.invalid/feed')
        self.assertEqual(fetch.call_count, 1)
        wait.assert_not_called()

    def test_history_stops_after_committed_page_and_resumes_on_next_run(self):
        day = date(2025, 1, 1)
        options = manager.Options(history_range=(day, day), history_pages=1)
        options.intervals['history'] = 120
        stop = threading.Event()

        def interrupt(event):
            if event['event'] == 'progress':
                stop.set()

        first = {'startIndex': 0, 'totalResults': 2, 'vulnerabilities': [fixture('CVE-2099-1234')]}
        with patch.object(intel, 'nvd', return_value=first), self.assertRaises(KeyboardInterrupt):
            manager.run_jobs(['history'], options, stop=stop, report=interrupt)
        interrupted = manager.read_journal()['history']
        self.assertEqual((interrupted['status'], interrupted['pages']), ('interrupted', 1))
        with intel.connect() as db:
            self.assertEqual(db.execute('SELECT status,offset FROM imports').fetchone()[:], ('interrupted', 1))
            db.execute("UPDATE import_runs SET status='running'")  # Simulate a process killed before final reporting.
        interrupted['status'] = 'running'
        manager.save_journal({'history': interrupted})
        second = {'startIndex': 1, 'totalResults': 2, 'vulnerabilities': [fixture('CVE-2099-5678')]}
        with patch.object(intel, 'nvd', return_value=second) as fetch:
            self.assertEqual(self.run_jobs('history', options=options, due=True), {'history': 'ok'})
        self.assertEqual(fetch.call_args.args[0]['startIndex'], 1)
        self.assertTrue(any(event['event']=='job_recovered' for event in self.events))
        with intel.connect() as db:
            self.assertEqual([row[0] for row in db.execute('SELECT status FROM import_runs ORDER BY id')],
                             ['interrupted', 'complete'])
            self.assertEqual(db.execute('SELECT COUNT(*) FROM cves').fetchone()[0], 2)

    def test_bulk_epss_joins_indexed_ids_and_preserves_scores_on_invalid_or_old_data(self):
        matched, unknown, kept, absent = ('CVE-2099-1001', 'CVE-2099-1002', 'CVE-2099-1003', 'CVE-2099-1004')
        with intel.connect() as db:
            intel.save_cves(db, [intel.normalize(fixture(identifier)) for identifier in (matched, unknown, kept)])
            intel.save_epss_scores(db, [(kept, {'score':.1,'percentile':.2,'date':'2025-01-01'})], intel.now())

        def snapshot(day, rows):
            return gzip.compress((f'#model_version:v5,score_date:{day}T12:00:00Z\ncve,epss,percentile\n'+rows).encode())

        with patch.object(epss_bulk, 'urlopen', return_value=Feed(snapshot('2025-01-03',
                f'{matched},0,0.74\n{absent},0.2,0.8\n'))) as fetch:
            self.assertEqual(self.run_jobs('epss'), {'epss': 'ok'})
        self.assertEqual(fetch.call_count, 1)
        self.assertEqual(intel.local_detail(matched)['epss'], {'score':0,'percentile':.74,'date':'2025-01-03'})
        self.assertIsNone(intel.local_detail(unknown)['epss'])
        self.assertEqual(intel.local_detail(kept)['epss']['date'], '2025-01-01')
        self.assertEqual(manager.read_journal()['epss']['result']['without_score_in_snapshot'], 2)
        for body in (snapshot('2025-01-02', f'{matched},0.4,0.6\n'),
                     snapshot('2025-01-04', f'{matched},0.5,0.6\n{unknown},nan,0.9\n'),
                     snapshot('2025-01-04', f'{matched},0.5,0.6\n')[:-5]):
            with patch.object(epss_bulk, 'download', return_value=body):
                self.assertEqual(self.run_jobs('epss'), {'epss': 'failed'})
            self.assertEqual(intel.local_detail(matched)['epss']['score'], 0)
        with intel.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM epss_checks').fetchone()[0], 3)

    def test_verified_backup_retention_does_not_touch_migration_backups(self):
        self.backups.mkdir()
        migration = self.backups / 'archive-pre-migration.sqlite3'
        migration.write_bytes(b'outside the scheduled backup set')
        options = manager.Options(retention=1)
        self.assertEqual(self.run_jobs('health', 'backup', options=options), {'health':'ok', 'backup':'ok'})
        first, = self.backups.glob('tc-sync-*.sqlite3')
        with patch.object(intel, 'verify_migration_backup', side_effect=ValueError('rejected')):
            self.assertEqual(self.run_jobs('backup', options=options), {'backup':'failed'})
        self.assertTrue(first.exists())
        self.assertEqual(self.run_jobs('backup', options=options), {'backup':'ok'})
        latest, = self.backups.glob('tc-sync-*.sqlite3')
        self.assertNotEqual(latest, first)
        self.assertTrue(migration.is_file())
        with closing(sqlite3.connect(latest)) as db:
            self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0], 'ok')
            self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(), [])


class Feed(io.BytesIO):
    headers = {}
