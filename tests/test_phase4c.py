import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

import categorization
import incident_archive
import intelligence
import news_archive
import server


class FakeFeed:
    def __init__(self, body=b'', headers=None):
        self.body = body
        self.headers = headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def read(self, limit):
        chunk, self.body = self.body[:limit], self.body[limit:]
        return chunk


class Phase4CArchiveTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.database = root / 'isolated-phase4c.sqlite3'
        self.enterContext(patch.dict(os.environ, {
            'TC_ENV': 'test', 'TC_DB': str(self.database),
            'TC_BACKUP_DIR': str(root / 'backups'), 'TC_OFFLINE': '1',
        }))
        self.enterContext(patch.object(intelligence, 'DB', self.database))
        with intelligence.connect() as connection:
            connection.execute(
                '''INSERT INTO cves
                (id,published,modified,score,severity,description,payload)
                VALUES(?,?,?,?,?,?,?)''',
                ('CVE-2025-1234', '2025-01-01', '2025-01-02', 7.5, 'HIGH',
                 'A web application vulnerability with a documented affected product.',
                 json.dumps({'id': 'CVE-2025-1234', 'affected_cpes': [], 'weaknesses': []})),
            )
            connection.execute(
                'INSERT INTO cve_products(id,vendor,product) VALUES(?,?,?)',
                ('CVE-2025-1234', 'apache', 'http_server'),
            )
            connection.execute(
                'INSERT INTO cve_cwes(id,cwe) VALUES(?,?)', ('CVE-2025-1234', 'CWE-79'),
            )
        news_archive.initialize_sources()

    @staticmethod
    def feed(title='Public advisory reports a patched vulnerability'):
        return f'''<?xml version="1.0"?>
        <rss version="2.0"><channel>
          <item><title>{title}</title>
            <link>https://thehackernews.com/2025/03/example.html?utm_source=feed</link>
            <pubDate>Wed, 12 Mar 2025 09:00:00 +0000</pubDate>
            <description>Long publisher copy must not be stored in this archive.</description>
          </item>
          <item><title>{title}</title>
            <link>https://thehackernews.com/2025/03/example.html?ref_src=second#story</link>
            <pubDate>Wed, 12 Mar 2025 09:00:00 +0000</pubDate>
          </item>
        </channel></rss>'''.encode()

    def test_metadata_only_incremental_sync_canonicalizes_and_deduplicates(self):
        with patch.object(news_archive, '_open_feed', return_value=FakeFeed(
            self.feed(), {'ETag': '"feed-v1"'},
        )):
            result = news_archive.sync_provider('the-hacker-news')
        self.assertEqual(result['status'], 'success')
        self.assertEqual((result['added'], result['duplicates']), (1, 1))
        listed = news_archive.list_news(source='the-hacker-news')
        self.assertEqual(listed['total'], 1)
        item = listed['items'][0]
        self.assertEqual(item['canonical_url'], 'https://thehackernews.com/2025/03/example.html')
        self.assertEqual(item['categories'], ['Guidance and policy', 'Vulnerability advisories'])
        self.assertNotIn('Long publisher copy', json.dumps(item))
        self.assertEqual(news_archive.news_coverage()['total'], 1)
        source = next(row for row in news_archive.news_sources() if row['id'] == 'the-hacker-news')
        self.assertEqual(source['status'], 'success')
        with intelligence.connect() as connection:
            self.assertEqual(connection.execute(
                "SELECT etag FROM news_sources WHERE id='the-hacker-news'"
            ).fetchone()[0], '"feed-v1"')

    def test_google_atom_article_links_are_accepted_and_canonicalized(self):
        body = b'''<?xml version="1.0"?>
        <feed xmlns="http://www.w3.org/2005/Atom">
          <entry>
                <title>Google publishes a security update</title>
                <published>2025-03-12T09:00:00Z</published>
                <link rel="alternate" href="http://security.googleblog.com/2025/03/example.html"/>
                <link rel="self" href="https://feeds.feedburner.com/example"/>
          </entry>
        </feed>'''
        with patch.object(news_archive, '_open_feed', return_value=FakeFeed(body)):
                result = news_archive.sync_provider('google-security')
        self.assertEqual((result['status'], result['added']), ('success', 1))
        item = news_archive.list_news(source='google-security')['items'][0]
        self.assertEqual(item['canonical_url'], 'https://security.googleblog.com/2025/03/example.html')

    def test_not_modified_checkpoint_keeps_existing_items(self):
        with patch.object(news_archive, '_open_feed', return_value=FakeFeed(self.feed())):
            news_archive.sync_provider('the-hacker-news')
        unchanged = HTTPError(
            'https://thehackernews.com/feed', 304, 'not modified', {}, None,
        )
        with patch.object(news_archive, '_open_feed', side_effect=unchanged):
            result = news_archive.sync_provider('the-hacker-news')
        self.assertEqual(result['status'], 'not_modified')
        self.assertEqual(news_archive.list_news()['total'], 1)
        source = next(row for row in news_archive.news_sources() if row['id'] == 'the-hacker-news')
        self.assertEqual(source['status'], 'not_modified')
        self.assertIsNotNone(source['last_success'])

    def test_provider_failure_is_reported_without_erasing_stored_news(self):
        with patch.object(news_archive, '_open_feed', return_value=FakeFeed(self.feed())):
            news_archive.sync_provider('the-hacker-news')
        failure = HTTPError(
            'https://thehackernews.com/feed', 403, 'forbidden', {}, None,
        )
        with patch.object(news_archive, '_open_feed', side_effect=failure), \
                patch.object(intelligence, 'wait'):
            result = news_archive.sync_provider('the-hacker-news')
        self.assertEqual(result['status'], 'failed')
        source = next(row for row in news_archive.news_sources() if row['id'] == 'the-hacker-news')
        self.assertEqual(source['status'], 'failed')
        self.assertEqual(source['last_success'][:10], news_archive.news_coverage()['latest_retrieval'][:10])
        self.assertIn('HTTP 403', source['detail'])
        self.assertEqual(news_archive.list_news()['total'], 1)

    def test_published_news_queries_are_paginated_and_ordered(self):
        with patch.object(news_archive, '_open_feed', return_value=FakeFeed(self.feed())):
            news_archive.sync_provider('the-hacker-news')
        parsed = server.news_filters('limit=5&page=1&sort=newest')
        self.assertEqual((parsed['limit'], parsed['sort']), (5, 'newest'))
        with self.assertRaises(ValueError):
            server.news_filters('page=0')
        with self.assertRaises(ValueError):
            server.news_filters('sort=untrusted')
        result = news_archive.list_news(page=1, limit=1, sort='newest')
        self.assertEqual(len(result['items']), 1)
        self.assertEqual(result['items'][0]['title'], 'Public advisory reports a patched vulnerability')

    def test_feed_parser_enforces_a_bounded_response_size(self):
        provider = news_archive.PROVIDER_BY_ID['the-hacker-news']
        with self.assertRaisesRegex(ValueError, '4 MiB response limit'):
            news_archive._parse_feed(b'x' * (news_archive.MAX_FEED_BYTES + 1), provider)

    def test_categories_use_indexed_metadata_and_published_incident_boundary(self):
        with intelligence.connect() as connection:
            condition, arguments = categorization.vulnerability_condition('Web Applications')
            self.assertEqual(connection.execute(
                'SELECT COUNT(*) FROM cves c WHERE ' + condition, arguments,
            ).fetchone()[0], 1)
            self.assertEqual(connection.execute(
                'SELECT COUNT(*) FROM cves c WHERE ' +
                categorization.vulnerability_condition('AI Security')[0],
                categorization.vulnerability_condition('AI Security')[1],
            ).fetchone()[0], 0)
        incident_archive.seed_reviewed_catalog()
        incident_archive.record_provider_run(
            'Phase 4C isolated test provider', intelligence.now(),
            candidates=[{
                'source_url': 'https://www.cisa.gov/test-advisory',
                'source_title': 'Candidate must remain unpublished',
                'published_at': None,
            }],
        )
        published = incident_archive.incident_list(category='Ransomware')
        self.assertGreater(len(published['items']), 0)
        self.assertTrue(all(item['title'] != 'Candidate must remain unpublished' for item in published['items']))
        self.assertEqual(len(categorization.INCIDENT_CATEGORIES), 12)

    def test_reviewed_php_investigations_publish_with_complete_provenance(self):
        results = incident_archive.seed_phase4c_reviewed_catalog()
        self.assertEqual(len(results), 2)
        self.assertTrue(all(result['status'] == 'published' for result in results))
        archive = incident_archive.incident_list(limit=20)
        self.assertEqual(archive['total'], 2)
        php_git = incident_archive.incident_detail('php-git-server-compromise-2021')
        self.assertTrue(php_git['evidence'])
        self.assertTrue(all(claim['evidence'] for claim in php_git['claims']))
        self.assertTrue(all(event['evidence'] for event in php_git['timeline']))
        cgi = incident_archive.incident_detail('php-cgi-cve-2024-4577-exploitation-reports')
        self.assertEqual(cgi['related_cves'][0]['id'], 'CVE-2024-4577')
        self.assertIsNone(cgi['occurrence_start'])
        self.assertEqual(cgi['date_precision'], 'unknown')

    def test_vulnerability_category_and_importance_filters_are_validated(self):
        parsed = server.filters('category=Web+Applications&important=1')
        self.assertEqual(parsed['category'], 'Web Applications')
        self.assertTrue(parsed['important'])
        with self.assertRaises(ValueError):
            server.filters('category=Unsupported')
        with self.assertRaises(ValueError):
            server.filters('important=true')
        year = server.filters('year=2025')
        self.assertEqual((year['start'], year['end']), ('2025-01-01', '2025-12-31'))
        with self.assertRaises(ValueError):
            server.filters('year=2025&start=2025-01-01')
        result = intelligence.list_records(category='Web Applications', compact=True)
        self.assertEqual([item['id'] for item in result['items']], ['CVE-2025-1234'])

    def test_incident_sector_filter_uses_published_verified_claims(self):
        incident_archive.seed_reviewed_catalog()
        params = server.incident_filters('sector=healthcare')
        results = incident_archive.incident_list(**params)
        self.assertEqual(results['total'], 1)
        self.assertEqual(results['items'][0]['slug'], 'wannacry-2017')


if __name__ == '__main__':
    unittest.main()
