import json
import os
import sqlite3
import tempfile
import threading
import unittest
from collections import deque
from http.server import ThreadingHTTPServer
from io import BytesIO
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import incident_archive as archive
import incident_providers
import intelligence as intel
import server


class PhaseFourA(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        database=Path(temporary.name)/'incident-test.sqlite3'
        self.enterContext(patch.dict(os.environ,{
            'TC_ENV':'test','TC_DB':str(database),
            'TC_BACKUP_DIR':str(Path(temporary.name)/'backups'),
            'TC_OFFLINE':'1','TC_ADMIN_TOKEN':''
        }))
        self.enterContext(patch.object(intel,'DB',database))
        with intel.connect() as connection:
            self.assertEqual(connection.execute('PRAGMA user_version').fetchone()[0],intel.SCHEMA_VERSION)

    @staticmethod
    def catalog():
        with archive.CURATED_CATALOG.open(encoding='utf-8') as stream:
            return json.load(stream)

    def test_curated_incidents_publish_idempotently_with_source_links(self):
        first=archive.seed_reviewed_catalog()
        self.assertEqual(len(first),4)
        self.assertTrue(all(result['status']=='published' for result in first))
        second=archive.seed_reviewed_catalog()
        self.assertTrue(all(result['changed'] is False for result in second))
        public=archive.incident_list(limit=10)
        self.assertEqual(public['total'],4)
        for item in public['items']:
            detail=archive.incident_detail(item['slug'])
            self.assertIsNotNone(detail)
            self.assertGreater(len(detail['evidence']),0)
            self.assertTrue(all(claim['evidence'] for claim in detail['claims']))
            self.assertTrue(all(event['evidence'] for event in detail['timeline']))
            self.assertEqual(detail['timeline'],sorted(
                detail['timeline'],key=lambda event:(event['occurred_on'],event['position'],event['id'])
            ))
        self.assertEqual(archive.incident_coverage()['published'],4)

    def test_drafts_are_hidden_and_publication_requires_evidence(self):
        payload=self.catalog()[0]
        archive.save_draft(payload)
        self.assertEqual(archive.incident_list()['total'],0)
        self.assertIsNone(archive.incident_detail(payload['slug']))
        invalid=json.loads(json.dumps(payload))
        invalid['claims'][0]['evidence']=[]
        archive.save_draft(invalid)
        with self.assertRaisesRegex(ValueError,'Every published claim'):
            archive.publish_incident(payload['slug'])
        self.assertIsNone(archive.incident_detail(payload['slug']))

    def test_duplicate_slug_and_identifier_are_rejected(self):
        payload=self.catalog()[0]
        archive.save_draft(payload)
        duplicate=json.loads(json.dumps(payload))
        duplicate['id']='incident-different-record'
        with self.assertRaisesRegex(ValueError,'already belongs'):
            archive.save_draft(duplicate)

    def test_listing_filters_only_published_incidents(self):
        archive.seed_reviewed_catalog()
        self.assertEqual(archive.incident_list(q='WannaCry')['total'],1)
        self.assertEqual(archive.incident_list(category='Ransomware')['total'],2)
        self.assertEqual(archive.incident_list(year='2023')['total'],1)
        self.assertEqual(archive.incident_list(category='unknown')['total'],0)

    def test_listing_is_strictly_chronological_with_undated_cases_by_first_documented_date(self):
        archive.seed_reviewed_catalog()
        archive.seed_phase4c_reviewed_catalog()
        def key(item):
            return item['chronology_date']
        newest=archive.incident_list(limit=50)['items']
        oldest=archive.incident_list(limit=50,order='oldest')['items']
        self.assertTrue(newest)
        self.assertEqual([key(i) for i in newest],sorted((key(i) for i in newest),reverse=True))
        self.assertEqual([key(i) for i in oldest],sorted(key(i) for i in oldest))
        for item in newest:
            if item['occurrence_start'] is None:
                self.assertEqual(item['chronology_basis'],'first_documented')
            else:
                self.assertEqual(item['chronology_basis'],'occurrence')
                self.assertTrue(item['chronology_date'].startswith(item['occurrence_start'][:7]))
        years={row['year'] for row in archive.incident_coverage()['by_year']}
        self.assertEqual(years,{key(i)[:4] for i in newest})
        for year in years:
            self.assertTrue(all(key(i).startswith(year) for i in archive.incident_list(year=year,limit=50)['items']))
        with self.assertRaises(ValueError):
            archive.incident_list(order='sideways')

    def test_listing_names_the_organizations_that_document_each_case(self):
        archive.seed_reviewed_catalog()
        items={item['slug']:item for item in archive.incident_list(limit=50)['items']}
        sources=items['wannacry-2017']['sources']
        self.assertTrue(1<=len(sources)<=4)
        self.assertEqual(len({source['organization'] for source in sources}),len(sources))
        self.assertTrue(all(source['url'].startswith('https://') for source in sources))

    def test_invalid_source_urls_are_rejected(self):
        payload=self.catalog()[0]
        payload['evidence'][0]['canonical_url']='http://example.org/advisory'
        with self.assertRaisesRegex(ValueError,'HTTPS URLs'):
            archive.save_draft(payload)

    def test_schema_v3_migration_preserves_existing_cve_rows_and_verified_backup(self):
        database=Path(os.environ['TC_DB']).parent/'legacy-v3.sqlite3'
        connection=sqlite3.connect(database)
        try:
            connection.executescript('''
                CREATE TABLE cves(id TEXT PRIMARY KEY,published TEXT,modified TEXT,score REAL,
                    severity TEXT,description TEXT,payload TEXT NOT NULL);
                CREATE TABLE imports(start TEXT,end TEXT,window TEXT,offset INTEGER,processed INTEGER,
                    completed INTEGER,updated TEXT,PRIMARY KEY(start,end));
            ''')
            connection.execute('INSERT INTO cves VALUES(?,?,?,?,?,?,?)',(
                'CVE-2017-0144','2017-03-17','2026-08-14',8.1,'HIGH',
                'Preserved source description','{"id":"CVE-2017-0144","affected_cpes":[],"weaknesses":[]}'))
            connection.execute('PRAGMA user_version=3')
            connection.commit()
        finally:
            connection.close()
        with patch.object(intel,'DB',database),patch.dict(os.environ,{'TC_DB':str(database)}):
            with intel.connect() as migrated:
                self.assertEqual(migrated.execute('PRAGMA user_version').fetchone()[0],intel.SCHEMA_VERSION)
                self.assertEqual(migrated.execute('SELECT description FROM cves WHERE id=?',
                    ('CVE-2017-0144',)).fetchone()[0],'Preserved source description')
                self.assertEqual(migrated.execute('PRAGMA integrity_check').fetchone()[0],'ok')
        backups=list(Path(os.environ['TC_BACKUP_DIR']).glob(f'legacy-v3-pre-migration-v3-to-v{intel.SCHEMA_VERSION}-*.sqlite3'))
        self.assertEqual(len(backups),1)
        self.assertEqual(intel.verify_migration_backup(backups[0],3,{'cves':1,'imports':0})['integrity_check'],'ok')

    def test_related_cve_and_attack_relationships_have_claim_provenance(self):
        archive.seed_reviewed_catalog()
        for item in archive.incident_list(limit=10)['items']:
            detail=archive.incident_detail(item['slug'])
            related_claims=[claim['claim_text'] for claim in detail['claims'] if claim['kind']=='related_cve']
            for cve in detail['related_cves']:
                self.assertIn(cve['claim'],related_claims)
                self.assertFalse(cve['indexed'])
                self.assertTrue(cve['nvd_url'].startswith('https://nvd.nist.gov/'))
            technique_claims=[claim['claim_text'] for claim in detail['claims'] if claim['kind']=='attack_relationship']
            for technique in detail['techniques']:
                self.assertIn(technique['claim_text'],technique_claims)

    def test_cisa_provider_allowlists_advisories_and_does_not_invent_year_dates(self):
        payload=[
            {'path':'/news-events/alerts/2025/03/01/sample-alert',
             'field_release_date':'2025',
             'teaser_html':'<article><time datetime="2025-03-01T12:00:00Z">Mar 01</time><h3><a>Documented advisory</a></h3></article>'},
            {'path':'https://example.com/fake','field_release_date':'2025','teaser_html':'<h3>Fake</h3>'},
            {'path':'/news-events/alerts/2024/01/01/no-date',
             'field_release_date':'2024','teaser_html':'<h3>Year-only advisory</h3>'}
        ]
        class Response(BytesIO):
            def geturl(self):return incident_providers.CISA_ADVISORY_INDEX
            def __enter__(self):return self
            def __exit__(self,*_):self.close()
        with patch.object(incident_providers,'urlopen',return_value=Response(json.dumps(payload).encode())):
            candidates=incident_providers.CisaAdvisoryProvider().fetch()
        self.assertEqual(len(candidates),2)
        self.assertEqual(candidates[0]['source_title'],'Documented advisory')
        self.assertEqual(candidates[0]['published_at'],'2025-03-01')
        self.assertIsNone(candidates[1]['published_at'])

    def test_discovery_candidates_remain_unreviewed_and_provider_failure_is_recorded(self):
        class Provider:
            name='Test provider'
            def fetch(self):
                return [{'source_url':'https://www.cisa.gov/news-events/alerts/2025/01/01/test',
                         'source_title':'Candidate advisory','published_at':'2025-01-01'}]
        result=incident_providers.discover(Provider())
        self.assertEqual(result['status'],'ok')
        candidate=archive.list_candidates()[0]
        self.assertEqual(candidate['status'],'unreviewed')
        self.assertEqual(candidate['source_title'],'Candidate advisory')
        class BrokenProvider:
            name='Broken provider'
            def fetch(self):raise OSError('sensitive provider details')
        with self.assertRaises(OSError):
            incident_providers.discover(BrokenProvider())
        with intel.connect() as connection:
            row=connection.execute(
                "SELECT status,detail FROM incident_provider_runs WHERE provider='Broken provider'"
            ).fetchone()
        self.assertEqual(row['status'],'failed')
        self.assertNotIn('sensitive',row['detail'])

    def start_server(self):
        previous=server.Handler.calls
        server.Handler.calls={key:deque() for key in ('read','lookup','sync')}
        self.enterContext(patch.object(server.Handler,'visitor_calls',{}))
        self.addCleanup(setattr,server.Handler,'calls',previous)
        self.enterContext(patch.object(server.Handler,'limits',{'read':240,'lookup':15,'sync':10}))
        self.enterContext(patch.object(server.Handler,'directory_root',server.WEB))
        httpd=ThreadingHTTPServer(('127.0.0.1',0),server.Handler)
        thread=threading.Thread(target=httpd.serve_forever,daemon=True)
        thread.start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(httpd.shutdown)
        return 'http://127.0.0.1:'+str(httpd.server_port)

    def test_public_api_and_protected_publication(self):
        payload=self.catalog()[0]
        base=self.start_server()
        self.assertEqual(json.loads(urlopen(base+'/api/incidents').read())['total'],0)
        token='phase4a-test-admin-token-with-sufficient-length-0001'
        encoded=json.dumps(payload).encode()
        with patch.dict(os.environ,{'TC_ADMIN_TOKEN':token}):
            request=Request(base+'/api/admin/incidents/draft',data=encoded,
                headers={'Content-Type':'application/json'},method='POST')
            with self.assertRaises(HTTPError) as response:
                urlopen(request)
            self.assertEqual(response.exception.code,401)
            self.assertEqual(json.loads(urlopen(base+'/api/incidents').read())['total'],0)
            request=Request(base+'/api/admin/incidents/draft',data=encoded,
                headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'},method='POST')
            draft=json.loads(urlopen(request).read())
            self.assertEqual(draft['status'],'draft')
            self.assertEqual(json.loads(urlopen(base+'/api/incidents').read())['total'],0)
            request=Request(base+'/api/admin/incidents/publish?slug='+payload['slug'],data=b'',
                headers={'Authorization':'Bearer '+token},method='POST')
            self.assertEqual(urlopen(request).status,200)
            record=json.loads(urlopen(base+'/api/incidents/'+payload['slug']).read())
            self.assertEqual(record['status'],'published')
            self.assertGreater(len(record['timeline']),0)
            evidence=json.loads(urlopen(base+'/api/incidents/'+payload['slug']+'/evidence').read())
            self.assertEqual(len(evidence),len(record['evidence']))
        self.assertEqual(json.loads(urlopen(base+'/api/incidents/coverage').read())['published'],1)


if __name__=='__main__':
    unittest.main()
