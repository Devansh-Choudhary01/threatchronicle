import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode

import incident_archive
import categorization
import intelligence as intel
import research_archive as archive
import server
from test_intelligence import fixture


class ResearchArchiveTests(unittest.TestCase):
    def setUp(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        db = work / 'research.sqlite3'
        self.enterContext(patch.dict(os.environ, {'TC_ENV': 'test', 'TC_DB': str(db), 'TC_OFFLINE': '1',
                                                  'TC_BACKUP_DIR': str(work / 'backups')}))
        self.enterContext(patch.object(intel, 'DB', db))
        with intel.connect() as conn:
            for identifier, published in [('CVE-2099-1111', '2025-12-31T23:58:00'),
                                          ('CVE-2099-1112', '2026-01-01T00:40:00')]:
                item = intel.normalize(fixture(identifier))
                item.update(published=published, modified='2026-02-01T15:40:00',
                            affected_cpes=['cpe:2.3:a:fixture_vendor:fixture_product:*:*:*:*:*:*:*:*'])
                intel.save_cves(conn, [item])
        incident_archive.seed_reviewed_catalog()

    def test_indexed_year_is_inclusive_and_has_an_independent_modification_axis(self):
        query = server.filters('year=2025&compact=1')
        self.assertEqual([item['id'] for item in intel.list_records(**query)['items']], ['CVE-2099-1111'])
        result = archive.vulnerability_history('kind=modification&start=2026-02-01&end=2026-02-01&limit=1')
        self.assertTrue(result['has_more'])
        self.assertEqual(result['by_year'][0]['indexed'], 2)
        self.assertEqual(len(result['items']), 1)
        for query in ['start=2025-12-31&end=2025-01-01', 'start=20251231', 'limit=31', 'limit=1&limit=2']:
            with self.subTest(query=query), self.assertRaises(ValueError):
                archive.vulnerability_history(query)

    def test_product_pivot_has_one_record_source_per_edge(self):
        with intel.connect() as db:
            db.execute("INSERT INTO cve_products VALUES('CVE-2099-0000','orphan','missing')")
        self.assertFalse(archive.entity_search('kind=vendor&q=orphan')['items'])
        self.assertIsNone(archive.relationships('kind=vendor&id=orphan'))
        product = archive.entity_search('kind=product&q=fixture')['items'][0]
        result = archive.relationships(urlencode({'kind': 'product', 'id': product['id'], 'limit': 1}))
        link = result['items'][0]
        self.assertTrue(result['has_more'])
        self.assertEqual(link['type'], 'affected_product')
        self.assertEqual(link['sources'][0]['url'], 'https://nvd.nist.gov/vuln/detail/' + link['target']['id'])

    def test_streamed_categories_match_sql_reference_with_overlapping_facets(self):
        with intel.connect() as db:
            db.executemany('INSERT INTO cve_products VALUES(?,?,?)', [
                ('CVE-2099-1111', 'fixture_vendor', 'apache_http_server'),
                ('CVE-2099-1111', 'nginx', 'postgresql'),
                ('CVE-2099-1112', 'fixture_vendor', 'linux-kernel'),
            ])
            db.execute("UPDATE cves SET description='web service boundary' WHERE id='CVE-2099-1111'")
            db.execute("INSERT INTO cve_cwes VALUES('CVE-2099-1111','CWE-79')")
            aggregates = categorization.vulnerability_category_counts(db)
            for row in aggregates:
                condition, values = categorization.vulnerability_condition(row['category'])
                expected = db.execute('SELECT count(*) FROM cves c WHERE '+condition, values).fetchone()[0]
                self.assertEqual(row['count'], expected, row['category'])

    def test_case_graph_uses_claim_citations_and_filters_out_drafts(self):
        case = archive.relationships('kind=incident&id=moveit-transfer-2023')
        self.assertTrue(case['items'])
        link = next(link for link in case['items'] if link['target']['id']=='CVE-2023-34362')
        self.assertTrue(link['claim'] and link['sources'])
        self.assertIsNone(link['target']['path'])  # Absent in the fixture's local CVE archive.
        with intel.connect() as conn:
            expected = {row[0] for row in conn.execute('''SELECT l.evidence_id
                FROM incident_claim_evidence l JOIN incident_related_cves r ON r.claim_id=l.claim_id
                WHERE r.cve_id='CVE-2023-34362' ''')}
            self.assertTrue({item['id'] for item in link['sources']} <= expected)
            conn.execute("UPDATE incidents SET status='draft' WHERE slug='moveit-transfer-2023'")
        self.assertIsNone(archive.relationships('kind=incident&id=moveit-transfer-2023'))

    def test_case_and_confirmed_milestone_date_bounds(self):
        result = incident_archive.incident_list(after='2023-05-27', before='2023-05-27')
        self.assertIn('moveit-transfer-2023', [item['slug'] for item in result['items']])
        self.assertFalse(incident_archive.incident_list(after='2099-12-20', before='2099-12-31')['items'])
        events = archive.milestones('start=2023-01-01&end=2023-12-31')
        self.assertTrue(events['items'])
        self.assertTrue(all(item['evidence'] for item in events['items']))
