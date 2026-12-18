import os
import socket
import tempfile
import threading
import unittest
from datetime import date
from pathlib import Path
from collections import deque
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import sqlite3
import json
from http.server import ThreadingHTTPServer

import intelligence as i
import server as app_server
from server import admin_authorized, filters
from history import import_range
from test_intelligence import fixture


class PhaseTwo(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        database=Path(tmp.name)/'isolated.sqlite'
        self.enterContext(patch.dict(os.environ,{'TC_ENV':'test','TC_DB':str(database),
            'TC_BACKUP_DIR':str(Path(tmp.name)/'backups'),'TC_OFFLINE':'1','TC_ADMIN_TOKEN':''}))
        self.enterContext(patch.object(i,'DB',database))

    def _existing_v2_database(self,identifier='CVE-2099-7777'):
        record=i.normalize(fixture(identifier))
        with i.connect() as db:i.save_cves(db,[record])
        db=sqlite3.connect(i.DB)
        try:db.execute('PRAGMA user_version=2');db.commit()
        finally:db.close()
        return record

    def _start_http_server(self):
        previous_calls=app_server.Handler.calls
        app_server.Handler.calls={name:deque() for name in ('read','lookup','sync')}
        self.enterContext(patch.object(app_server.Handler,'visitor_calls',{}))
        self.addCleanup(setattr,app_server.Handler,'calls',previous_calls)
        self.enterContext(patch.object(app_server.Handler,'directory_root',app_server.WEB))
        self.enterContext(patch.object(app_server.Handler,'spa',False))
        httpd=ThreadingHTTPServer(('127.0.0.1',0),app_server.Handler)
        thread=threading.Thread(target=httpd.serve_forever,daemon=True)
        thread.start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(httpd.shutdown)
        return 'http://127.0.0.1:'+str(httpd.server_port)

    def test_publisher_images_allowed_over_https_only_without_referrer(self):
        base=self._start_http_server()
        with urlopen(base+'/',timeout=5) as response:
            policy=response.headers['Content-Security-Policy']
            self.assertEqual(response.headers['Referrer-Policy'],'no-referrer')
        image=next(part.split() for part in policy.split(';') if part.split()[:1]==['img-src'])
        self.assertIn('https:',image)
        self.assertNotIn('http:',image)
        self.assertNotIn('*',image)

    def test_head_answers_app_routes_like_get(self):
        base=self._start_http_server()
        with patch.object(app_server.Handler,'spa',True):
            for path in ('/','/vulnerabilities','/cve/CVE-2021-44228'):
                with urlopen(Request(base+path,method='HEAD'),timeout=5) as response:
                    self.assertEqual(response.status,200)
                    self.assertEqual(response.read(),b'')
        with self.assertRaises(HTTPError) as caught:
            urlopen(Request(base+'/not-a-page',method='HEAD'),timeout=5)
        self.assertEqual(caught.exception.code,404)

    def test_hardened_headers_and_control_characters_rejected(self):
        base=self._start_http_server()
        with urlopen(base+'/',timeout=5) as response:
            self.assertEqual(response.headers['Server'].strip(),'ThreatChronicle')
            self.assertEqual(response.headers['X-Frame-Options'],'DENY')
            self.assertIn('geolocation=()',response.headers['Permissions-Policy'])
        with self.assertRaises(HTTPError) as caught:
            urlopen(base+'/index.html%00',timeout=5)
        self.assertEqual(caught.exception.code,400)
        with self.assertRaises(HTTPError) as caught:
            urlopen(base+'/api/news?q=%00',timeout=5)
        self.assertIn(caught.exception.code,(400,403))

    def test_ai_post_accepts_local_dev_origin_and_refuses_other_sites(self):
        base=self._start_http_server()
        app_server.Handler.calls={name:deque() for name in ('read','lookup','sync','ai','research')}
        body=json.dumps({'record_type':'cve','record_id':'CVE-2099-0001','task':'simple'}).encode()
        def post(origin):
            request=Request(base+'/api/ai/research',data=body,method='POST',
                            headers={'Content-Type':'application/json','Origin':origin})
            try:
                with urlopen(request,timeout=5) as response:return response.status
            except HTTPError as error:return error.code
        self.assertNotEqual(post('http://127.0.0.1:5173'),403)
        self.assertNotEqual(post('http://localhost:5173'),403)
        self.assertEqual(post('https://evil.example'),403)
        self.assertEqual(post('http://127.0.0.1:5174'),403)

    def test_phase_one_upgrade(self):
        record=i.normalize(fixture())
        record['affected_cpes']=['cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*']
        record['weaknesses']=['CWE-42']
        with sqlite3.connect(i.DB,factory=i.ClosingConnection) as db:
            db.execute('CREATE TABLE cves(id TEXT PRIMARY KEY,published TEXT,modified TEXT,score REAL,severity TEXT,description TEXT,payload TEXT NOT NULL)')
            db.execute('INSERT INTO cves VALUES(?,?,?,?,?,?,?)',(record['id'],record['published'],record['modified'],9.8,'CRITICAL',record['description'],json.dumps(record)))
        self.assertEqual(i.list_records(product='product',vendor='vendor',cwe='CWE-42',compact=True)['total'],1)
        old={**record,'modified':'1990','affected_cpes':[]}
        with i.connect() as db:i.save_cves(db,[old])
        self.assertEqual(i.list_records(vendor='Vendor')['total'],1)
        revised={**record,'affected_cpes':[]}
        with i.connect() as db:i.save_cves(db,[revised])
        self.assertEqual(i.list_records(vendor='vendor')['total'],0)
        self.assertEqual(i.list_records(start='2099-01-01',end='2099-01-01')['total'],1)
        self.assertEqual(i.list_records(end='2098-12-31')['total'],0)

    def test_import_resume(self):
        day=date(2099,1,1)
        pages=[{'startIndex':0,'vulnerabilities':[fixture()],'totalResults':2},KeyboardInterrupt()]
        with patch.object(i,'nvd',side_effect=pages),self.assertRaises(KeyboardInterrupt):import_range(day,day,lambda _:None)
        job=i.overview()['coverage']['imports'][0]
        self.assertEqual(job['status'],'interrupted')
        self.assertEqual(job['attempts'],1)
        self.assertEqual(i.overview()['coverage']['runs'][0]['status'],'interrupted')
        with patch.object(i,'nvd',return_value={'startIndex':1,'vulnerabilities':[fixture('CVE-2099-8888')],'totalResults':2}) as fetch:
            job=import_range(day,day,lambda _:None)
            self.assertEqual(job['processed'],2)
            self.assertEqual(job['completed'],1)
            self.assertEqual(job['status'],'complete')
            self.assertEqual(job['attempts'],2)
            self.assertEqual(fetch.call_args.args[0]['startIndex'],1)
            self.assertEqual(job,import_range(day,day))
            self.assertEqual(fetch.call_count,1)
        self.assertEqual(i.overview()['stats']['indexed'],2)
        sources={s['name']:s for s in i.overview()['sources']}
        self.assertEqual(sources['NVD']['status'],'pending')
        self.assertEqual(sources['NVD historical']['status'],'ok')

    def test_paginated_import_is_idempotent(self):
        day=date(2099,1,1)
        responses=[
            {'startIndex':0,'vulnerabilities':[fixture('CVE-2099-8100')],'totalResults':2},
            {'startIndex':1,'vulnerabilities':[fixture('CVE-2099-8100')],'totalResults':2}
        ]
        with patch.object(i,'nvd',side_effect=responses) as fetch:
            result=import_range(day,day,lambda _:None)
        self.assertEqual([call.args[0]['startIndex'] for call in fetch.call_args_list],[0,1])
        self.assertEqual(result['processed'],2)
        self.assertEqual(i.list_records()['total'],1)
        with patch.object(i,'nvd') as fetch:
            self.assertEqual(import_range(day,day,lambda _:None)['completed'],1)
            fetch.assert_not_called()

    def test_page_limit_pauses_and_resumes(self):
        day=date(2099,1,2)
        first={'startIndex':0,'vulnerabilities':[fixture('CVE-2099-8200')],'totalResults':2}
        second={'startIndex':1,'vulnerabilities':[fixture('CVE-2099-8201')],'totalResults':2}
        progress=[]
        with patch.object(i,'nvd',return_value=first):
            paused=import_range(day,day,progress.append,max_pages=1)
        self.assertEqual(len(progress),1)
        self.assertIn('page 1',progress[0])
        self.assertEqual((paused['status'],paused['offset'],paused['completed']),('paused',1,0))
        with patch.object(i,'nvd',return_value=second) as fetch:
            completed=import_range(day,day,lambda _:None)
        self.assertEqual(fetch.call_args.args[0]['startIndex'],1)
        self.assertEqual((completed['status'],completed['processed'],completed['attempts']),('complete',2,2))
        self.assertEqual([r['status'] for r in i.overview()['coverage']['runs']],['complete','paused'])

    def test_upstream_failure_is_recorded_and_resumable(self):
        day=date(2099,1,3)
        page={'startIndex':0,'vulnerabilities':[fixture('CVE-2099-8300')],'totalResults':2}
        with patch.object(i,'nvd',side_effect=[page,OSError('private provider response')]),self.assertRaises(OSError):
            import_range(day,day,lambda _:None)
        job=i.overview()['coverage']['imports'][0]
        self.assertEqual((job['status'],job['offset'],job['processed']),('failed',1,1))
        self.assertNotIn('private',job['last_error'])
        self.assertEqual(i.overview()['coverage']['runs'][0]['status'],'failed')
        self.assertEqual(i.overview()['coverage']['failed_attempts'][0]['name'],'NVD historical')
        with patch.object(i,'nvd',return_value={'startIndex':1,'vulnerabilities':[fixture('CVE-2099-8301')],'totalResults':2}) as fetch:
            resumed=import_range(day,day,lambda _:None)
        self.assertEqual(fetch.call_args.args[0]['startIndex'],1)
        self.assertEqual(resumed['status'],'complete')

    def test_page_rollback(self):
        day=date(2099,1,1)
        with patch.object(i,'nvd',return_value={'startIndex':1,'totalResults':2,'vulnerabilities':[fixture()]}),self.assertRaises(ValueError):import_range(day,day)
        self.assertEqual(i.overview()['coverage']['imports'][0]['offset'],0)
        self.assertEqual(i.list_records()['total'],0)

    def test_filter_validation(self):
        for query in ['known=yes','limit=101','page=-1','sort=x','date=x','q=1&q=2','start=2025-02-29','start=2021-12-10&end=2021-11-10','severity=custom','cwe=any']:
            with self.subTest(query=query),self.assertRaises(ValueError):filters(query)
        self.assertEqual(filters('known=1&severity=high&limit=1')['severity'],'HIGH')

    def test_retry(self):
        retry=HTTPError(i.NVD,429,'limited',{'Retry-After':'30'},None)
        with patch.object(i.time,'sleep') as sleep,patch.object(i,'get_json',side_effect=[retry,{'ok':True}]):
            self.assertTrue(i.nvd({})['ok'])
            sleep.assert_any_call(30)
        with patch.object(i.time,'sleep'),patch.object(i,'get_json',side_effect=retry) as get:
            with self.assertRaises(HTTPError):i.nvd({})
            self.assertEqual(get.call_count,4)

    def test_epss_batches_and_caches_missing_scores(self):
        records=[i.normalize(fixture(f'CVE-2099-{8400+n}')) for n in range(121)]
        with i.connect() as db:i.save_cves(db,records)
        def response(url,*_):
            from urllib.parse import parse_qs,urlsplit
            ids=parse_qs(urlsplit(url).query)['cve'][0].split(',')
            self.assertLessEqual(len(ids),i.EPSS_BATCH_SIZE)
            return {'data':[{'cve':id,'epss':'0.12','percentile':'0.9','date':'2099-01-03'} for id in ids]}
        with patch.object(i,'get_json',side_effect=response) as fetch:
            result=i.sync_epss(limit=121)
        self.assertEqual(fetch.call_count,3)
        self.assertEqual(result,{'checked':121,'scored':121,'without_score':0})
        self.assertEqual(i.overview()['stats']['epss_scored'],121)

        with i.connect() as db:i.save_cves(db,[i.normalize(fixture('CVE-2099-8999'))])
        with patch.object(i,'get_json',return_value={'data':[]}) as fetch:
            unknown=i.sync_epss(limit=1)
            self.assertEqual(unknown,{'checked':1,'scored':0,'without_score':1})
            self.assertEqual(i.sync_epss(limit=1)['checked'],0)
            self.assertEqual(fetch.call_count,1)
        self.assertIsNone(i.local_detail('CVE-2099-8999')['epss'])

    def test_epss_retries_rate_limited_batch(self):
        retry=HTTPError(i.EPSS,429,'limited',{'Retry-After':'2'},None)
        record=i.normalize(fixture('CVE-2099-8500'))
        with i.connect() as db:i.save_cves(db,[record])
        result={'data':[{'cve':record['id'],'epss':'0.1','percentile':'0.5','date':'2099-01-04'}]}
        with patch.object(i.time,'sleep') as sleep,patch.object(i,'get_json',side_effect=[retry,result]) as fetch:
            self.assertEqual(i.sync_epss(limit=1)['scored'],1)
            self.assertEqual(fetch.call_count,2)
            sleep.assert_called_once_with(2)

    def test_overview_exposes_coverage_and_storage(self):
        record=i.normalize(fixture('CVE-2099-8600'))
        with i.connect() as db:
            i.save_cves(db,[record])
            db.execute('INSERT INTO kev VALUES(?,?)',(record['id'],json.dumps({'cveID':record['id']})))
        overview=i.overview()
        self.assertEqual(overview['stats']['indexed'],1)
        self.assertEqual(overview['stats']['critical'],1)
        self.assertEqual(overview['stats']['cvss_scored'],1)
        self.assertEqual(overview['stats']['epss_scored'],0)
        self.assertEqual(overview['stats']['known_indexed'],1)
        self.assertEqual(overview['coverage']['by_year'][0],{'year':'2099','indexed':1,'scored':1,'epss':0,'kev':1})
        self.assertGreater(overview['coverage']['storage']['database_bytes'],0)
        self.assertEqual(overview['coverage']['storage']['total_bytes'],
                         sum(overview['coverage']['storage'][key] for key in ('database_bytes','wal_bytes','shm_bytes')))

    def test_admin_sync_requires_configured_bearer_token(self):
        self.assertFalse(admin_authorized(None,token=''))
        self.assertFalse(admin_authorized('Bearer wrong',token='expected'))
        self.assertTrue(admin_authorized('Bearer expected',token='expected'))

    def test_unauthorized_http_sync_never_starts_provider_and_public_ui_has_no_control(self):
        token='phase2d-test-token-with-sufficient-length-0001'
        base=self._start_http_server()
        with patch.dict(os.environ,{'TC_ADMIN_TOKEN':token,'TC_OFFLINE':'1'}),patch.object(app_server,'start_sync') as provider_sync:
            response=urlopen(base+'/',timeout=5)
            page=response.read().decode()
            self.assertNotIn('id="sync"',page)
            self.assertNotIn('TC_ADMIN_TOKEN',page)
            app_script=(app_server.WEB/'app.js').read_text(encoding='utf-8')
            self.assertNotIn('/api/sync',app_script)
            for authorization in (None,'Bearer wrong-token'):
                headers={}
                if authorization:headers['Authorization']=authorization
                request=Request(base+'/api/sync',data=b'',headers=headers,method='POST')
                with self.assertRaises(HTTPError) as response:
                    urlopen(request,timeout=5)
                self.assertEqual(response.exception.code,401)
            provider_sync.assert_not_called()

    def test_request_size_limits(self):
        base=self._start_http_server()
        with self.assertRaises(HTTPError) as response:
            urlopen(base+'/api/overview?q='+'x'*2050,timeout=5)
        self.assertEqual(response.exception.code,414)
        request=Request(base+'/api/sync',data=b'x',method='POST')
        with self.assertRaises(HTTPError) as response:
            urlopen(request,timeout=5)
        self.assertEqual(response.exception.code,403)
        host=base.removeprefix('http://')
        with socket.create_connection(('127.0.0.1',int(host.rsplit(':',1)[1])),timeout=5) as client:
            request_line=b'GET /'+b'x'*(app_server.MAX_REQUEST_LINE+10)+b' HTTP/1.1\r\n'
            client.sendall(request_line+b'Host: '+host.encode()+b'\r\nConnection: close\r\n\r\n')
            response=client.recv(1024)
        self.assertIn(b'414',response.split(b'\r\n',1)[0])

    def test_runtime_environment_separates_test_production_and_local_server(self):
        repo_fixture=Path(__file__).resolve().parent/'fixture.sqlite3'
        with patch.dict(os.environ,{'TC_ENV':'test','TC_DB':str(repo_fixture)}),patch.object(i,'DB',repo_fixture):
            with self.assertRaisesRegex(ValueError,'temporary database'):
                i.validate_runtime_configuration()
        database=Path(tempfile.gettempdir())/'phase2d-test-prod.sqlite3'
        backups=database.parent/'phase2d-test-prod-backups'
        with patch.dict(os.environ,{'TC_ENV':'production','TC_DB':str(database),'TC_BACKUP_DIR':str(backups)}),patch.object(i,'DB',database):
            with self.assertRaisesRegex(ValueError,'Production cannot use'):
                i.validate_runtime_configuration()
        with patch.object(app_server.intel,'validate_runtime_configuration',return_value='production'):
            with patch.dict(os.environ,{'TC_ENV':'production','TC_PUBLIC_HOSTS':'','TC_TRUSTED_PROXY_HEADER':'CF-Connecting-IP'}):
                with self.assertRaisesRegex(ValueError,'TC_PUBLIC_HOSTS'):
                    app_server.validate_server_configuration()
            with patch.dict(os.environ,{'TC_ENV':'production','TC_PUBLIC_HOSTS':'localhost','TC_TRUSTED_PROXY_HEADER':'CF-Connecting-IP'}):
                with self.assertRaisesRegex(ValueError,'TC_PUBLIC_HOSTS'):
                    app_server.validate_server_configuration()
            with patch.dict(os.environ,{'TC_ENV':'production','TC_PUBLIC_HOSTS':'threatchronicle.example.org','TC_TRUSTED_PROXY_HEADER':''}):
                with self.assertRaisesRegex(ValueError,'TC_TRUSTED_PROXY_HEADER'):
                    app_server.validate_server_configuration()
            with patch.dict(os.environ,{'TC_ENV':'production','TC_PUBLIC_HOSTS':'threatchronicle.example.org',
                                        'TC_TRUSTED_PROXY_HEADER':'CF-Connecting-IP','TC_OFFLINE':'0'}):
                self.assertEqual(app_server.validate_server_configuration(),'production')
        with patch.dict(os.environ,{'TC_ADMIN_TOKEN':'short'}):
            with self.assertRaisesRegex(ValueError,'at least 32 characters'):
                app_server.validate_server_configuration()

    def test_migration_backup_creation_and_verification_failures_block_migration(self):
        self._existing_v2_database()
        for helper in ('_copy_database','verify_migration_backup'):
            with self.subTest(helper=helper),patch.object(i,helper,side_effect=OSError('injected backup failure')):
                with self.assertRaises(OSError):
                    with i.connect():pass
                check=sqlite3.connect(i.DB)
                try:
                    self.assertEqual(check.execute('PRAGMA user_version').fetchone()[0],2)
                    self.assertEqual(check.execute('SELECT COUNT(*) FROM cves').fetchone()[0],1)
                finally:check.close()

    def test_migration_failure_is_recorded_and_recovers_from_verified_backup(self):
        self._existing_v2_database('CVE-2099-7778')
        with patch.object(i,'index_facets',side_effect=RuntimeError('injected migration failure')):
            with self.assertRaisesRegex(RuntimeError,'injected migration failure'):
                with i.connect():pass
        check=sqlite3.connect(i.DB)
        try:
            self.assertEqual(check.execute('PRAGMA user_version').fetchone()[0],2)
            self.assertEqual(check.execute('SELECT COUNT(*) FROM cves').fetchone()[0],1)
        finally:check.close()
        backup_dir=Path(os.environ['TC_BACKUP_DIR'])
        failed_backups=list(backup_dir.glob(f'*-pre-migration-v2-to-v{i.SCHEMA_VERSION}-*.sqlite3'))
        self.assertEqual(len(failed_backups),1)
        failed_record=json.loads(Path(str(failed_backups[0])+'.migration.json').read_text(encoding='utf-8'))
        self.assertEqual(failed_record['status'],'failed')
        self.assertEqual(failed_record['backup_verification']['quick_check'],'ok')
        with i.connect() as db:
            self.assertEqual(db.execute('PRAGMA user_version').fetchone()[0],i.SCHEMA_VERSION)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM cves').fetchone()[0],1)
        backups=list(backup_dir.glob(f'*-pre-migration-v2-to-v{i.SCHEMA_VERSION}-*.sqlite3'))
        self.assertEqual(len(backups),2)
        results=[json.loads(Path(str(path)+'.migration.json').read_text(encoding='utf-8')) for path in backups]
        self.assertEqual(sum(item['status']=='completed' for item in results),1)
        completed=next(item for item in results if item['status']=='completed')
        self.assertEqual(completed['pre_migration_table_counts']['cves'],1)

    def test_source_failures_and_counts(self):
        i.state('NVD','ok','synced',processed=7)
        i.state('NVD','error',i.source_error(ValueError('private error detail')))
        src=next(s for s in i.overview()['sources'] if s['name']=='NVD')
        self.assertEqual(src['processed'],7)
        self.assertNotIn('private',src['detail'])
        self.assertTrue(src['last_success'])

    def test_version_bounds(self):
        raw=fixture()
        raw['cve']['configurations']=[{'nodes':[{'cpeMatch':[{'vulnerable':True,'criteria':'cpe:2.3:a:a:b:*:*:*:*:*:*:*:*','versionEndExcluding':'2'}]}]}]
        self.assertEqual(i.normalize(raw)['affected_versions'][0]['versionEndExcluding'],'2')
