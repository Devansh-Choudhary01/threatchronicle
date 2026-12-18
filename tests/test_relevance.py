import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import intelligence as intel
import server
from test_intelligence import fixture


class RelevanceSortTests(unittest.TestCase):
    def setUp(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        db = work / 'relevance.sqlite3'
        self.enterContext(patch.dict(os.environ, {'TC_ENV': 'test', 'TC_DB': str(db), 'TC_OFFLINE': '1',
                                                  'TC_BACKUP_DIR': str(work / 'backups')}))
        self.enterContext(patch.object(intel, 'DB', db))
        with intel.connect() as conn:
            for identifier, published, score in [('CVE-2099-1000', '2099-01-01T00:00:00', 5.0),
                                                 ('CVE-2099-10001', '2099-03-01T00:00:00', 9.8),
                                                 ('CVE-2099-2000', '2099-02-01T00:00:00', 7.5),
                                                 ('CVE-2099-3000', '2099-04-01T00:00:00', 9.9)]:
                item = intel.normalize(fixture(identifier))
                item.update(published=published, score=score)
                intel.save_cves(conn, [item])
            conn.execute('INSERT INTO kev VALUES(?,?)', ('CVE-2099-2000', json.dumps({'cveID': 'CVE-2099-2000'})))

    def ids(self, **query):
        return [item['id'] for item in intel.list_records(compact=True, **query)['items']]

    def test_exact_id_then_prefix_then_kev_then_score(self):
        self.assertEqual(self.ids(q='cve-2099-1000', sort='relevance'), ['CVE-2099-1000', 'CVE-2099-10001'])
        self.assertEqual(self.ids(q='fixture', sort='relevance'),
                         ['CVE-2099-2000', 'CVE-2099-3000', 'CVE-2099-10001', 'CVE-2099-1000'])

    def test_relevance_without_query_and_server_validation(self):
        self.assertEqual(self.ids(sort='relevance')[0], 'CVE-2099-2000')
        self.assertEqual(server.filters('q=x&sort=relevance')['sort'], 'relevance')
        with self.assertRaises(ValueError):
            server.filters('sort=random')


if __name__ == '__main__':
    unittest.main()
