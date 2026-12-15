import copy
import json
import tempfile
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

import incident_admin as admin
import incident_archive as archive
import incident_providers as providers
import intelligence as intel


class Discovery(unittest.TestCase):
    def setUp(self):
        tmp=self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(intel,'DB',Path(tmp)/'isolated.sqlite'))
        self.case=json.loads(archive.CURATED_CATALOG.read_text(encoding='utf8'))[0]
        self.candidate={'source_url':self.case['evidence'][0]['canonical_url'],'source_title':'Fixture advisory','published_at':None}

    def test_deduplicate_and_reopen_changed_evidence(self):
        for name in ['CISA','CISA RSS']:
            archive.record_provider_run(name,intel.now(),candidates=[self.candidate])
        rows=archive.list_candidates()
        self.assertEqual(len(rows),1)
        with intel.connect() as db:admin.review(db,rows[0]['id'],'Insufficient incident evidence')
        self.assertFalse(archive.list_candidates())
        archive.record_provider_run('CISA',intel.now(),candidates=[{**self.candidate,'source_title':'Updated title'}])
        self.assertEqual(len(archive.list_candidates()),1)
        self.assertEqual(archive.incident_coverage()['published'],0)

    def test_review_requires_source_and_explicit_publication(self):
        archive.record_provider_run('Fixture',intel.now(),candidates=[self.candidate])
        id=archive.list_candidates()[0]['id']
        broken=copy.deepcopy(self.case)
        broken['evidence'][0]['canonical_url']='https://example.invalid/unrelated'
        with self.assertRaises(ValueError),intel.connect() as db:admin.review(db,id,'review',broken)
        with intel.connect() as db:admin.review(db,id,'review',self.case)
        self.assertIsNone(archive.incident_detail(self.case['slug']))
        self.assertEqual(len(archive.list_candidates(status='reviewed')),1)
        self.assertEqual(archive.publish_incident(self.case['slug'])['revision'],2)
        self.assertEqual(len(archive.revision_history(self.case['slug'])),2)

    def test_conditional_fetch_preserves_checkpoint(self):
        p=providers.FeedProvider('MSRC')
        cursor={'etag':'example','sha256':'test'}
        archive.record_provider_run(p.name,intel.now(),checkpoint=cursor,candidates=[self.candidate])
        with patch.object(providers,'urlopen',side_effect=HTTPError(p.endpoint,304,'unchanged',{},None)) as fetch:
            self.assertEqual(providers.discover(p)['discovered'],0)
        self.assertEqual(fetch.call_args.args[0].get_header('If-none-match'),'example')
        self.assertEqual(p.checkpoint,cursor)
        self.assertEqual(len(archive.list_candidates()),1)

    def test_restricted_and_transient_errors(self):
        p=providers.FeedProvider('CERT-EU')
        for code,calls in [(403,1),(503,3)]:
            with patch.object(p,'fetch',side_effect=HTTPError(p.endpoint,code,'',{},None)) as fetch,patch.object(intel,'wait'),self.assertRaises(HTTPError):
                providers.discover(p)
            self.assertEqual(fetch.call_count,calls)

    def test_source_allowlists(self):
        p=providers.FeedProvider('CERT-In')
        html=b'<a href="s2cMainServlet?pageid=PUBVLNOTES02&amp;VLCODE=CIAD-2099-0001"></a><a href="https://example.invalid/s2cMainServlet?pageid=PUBVLNOTES02&amp;VLCODE=CIAD-2099-0002"></a>'
        self.assertEqual(len(p.parse(html)),1)
        feed=providers.FeedProvider('MSRC')
        with self.assertRaises(ValueError):feed.parse(b'<!DOCTYPE rss><rss/>')
        with self.assertRaises(ValueError):feed.parse(b'<rss><channel><item><title>sample</title><link>https://example.invalid</link></item></channel></rss>')

    def test_scheduler_honors_recent_attempts(self):
        for name in ['CISA',*providers.FEEDS]:
            archive.record_provider_run(name,intel.now(),candidates=[])
        with patch.object(sys,'argv',['incident_admin.py','schedule']),patch.object(admin,'discover_sources') as fetch,patch.object(admin.time,'sleep',side_effect=KeyboardInterrupt):
            self.assertEqual(admin.main(),0)
            fetch.assert_not_called()
