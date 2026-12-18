import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import intelligence
import news_archive
from test_phase4c import FakeFeed


class NewsImageTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        database = root / 'news-images.sqlite3'
        self.enterContext(patch.dict(os.environ, {'TC_ENV': 'test', 'TC_DB': str(database),
                                                  'TC_BACKUP_DIR': str(root / 'backups'), 'TC_OFFLINE': '1'}))
        self.enterContext(patch.object(intelligence, 'DB', database))
        news_archive.initialize_sources()

    def test_image_urls_must_be_public_https(self):
        ok = news_archive.image_url
        self.assertEqual(ok('https://cdn.example.org/a.jpg?w=1'), 'https://cdn.example.org/a.jpg?w=1')
        self.assertEqual(ok('/img/b.png', 'https://thehackernews.com/x.html'), 'https://thehackernews.com/img/b.png')
        for bad in ['http://cdn.example.org/a.jpg', 'javascript:alert(1)', 'data:image/png;base64,AA',
                    'https://user:pw@cdn.example.org/a.jpg', 'https://127.0.0.1/a.jpg', 'https://10.0.0.5/a.jpg',
                    'https://localhost/a.jpg', 'https://cdn.example.org:8443/a.jpg', 'x' * 3000, None]:
            with self.subTest(bad=bad):
                self.assertIsNone(ok(bad))

    def test_page_image_prefers_open_graph_and_stops_at_body(self):
        body = b'''<html><head><meta name="twitter:image" content="https://cdn.example.org/t.jpg">
        <meta property="og:image" content="/media/og.jpg"></head>
        <body><meta property="og:image:secure_url" content="https://evil.example/late.jpg"></body></html>'''
        self.assertEqual(news_archive.page_image(body, 'https://thehackernews.com/a.html'),
                         'https://thehackernews.com/media/og.jpg')
        self.assertIsNone(news_archive.page_image(b'<html><head></head><body></body></html>', 'https://x.org/'))

    def test_feed_images_are_stored_and_listed_and_missing_ones_are_looked_up_once(self):
        feed = b'''<?xml version="1.0"?>
        <rss version="2.0" xmlns:media="http://search.yahoo.com/mrss/"><channel>
          <item><title>Feed with an image</title><link>https://thehackernews.com/2025/03/one.html</link>
            <pubDate>Wed, 12 Mar 2025 09:00:00 +0000</pubDate>
            <enclosure url="https://blogger.googleusercontent.com/img/one.jpg" type="image/jpeg" length="1"/></item>
          <item><title>Feed without an image</title><link>https://thehackernews.com/2025/03/two.html</link>
            <pubDate>Wed, 12 Mar 2025 08:00:00 +0000</pubDate></item>
        </channel></rss>'''
        page = FakeFeed(b'<html><head><meta property="og:image" content="https://blogger.googleusercontent.com/img/two.jpg"></head></html>',
                        {'Content-Type': 'text/html; charset=utf-8'})
        with patch.object(news_archive, '_open_feed', side_effect=[FakeFeed(feed), page]) as opened:
            result = news_archive.sync_provider('the-hacker-news')
        self.assertEqual(result['images'], {'checked': 1, 'found': 1})
        self.assertEqual(opened.call_count, 2)
        images = {item['title']: item['image_url'] for item in news_archive.list_news(source='the-hacker-news')['items']}
        self.assertEqual(images, {'Feed with an image': 'https://blogger.googleusercontent.com/img/one.jpg',
                                  'Feed without an image': 'https://blogger.googleusercontent.com/img/two.jpg'})
        # A second sync does not fetch article pages again.
        with patch.object(news_archive, '_open_feed', side_effect=[FakeFeed(feed)]) as opened:
            again = news_archive.sync_provider('the-hacker-news')
        self.assertEqual((again['images'], opened.call_count), ({'checked': 0, 'found': 0}, 1))


    def test_renamed_article_link_keeps_only_the_current_link(self):
        def feed(slug):
            return FakeFeed(f'''<?xml version="1.0"?><rss version="2.0"><channel>
              <item><title>Phishing kit hijacks Microsoft 365 accounts</title>
              <link>https://thehackernews.com/2025/03/{slug}.html</link>
              <pubDate>Wed, 12 Mar 2025 09:00:00 +0000</pubDate></item></channel></rss>'''.encode())
        none = FakeFeed(b'<html></html>', {'Content-Type': 'text/html'})
        with patch.object(news_archive, '_open_feed', side_effect=[feed('old-slug'), none]):
            news_archive.sync_provider('the-hacker-news')
        with patch.object(news_archive.intel, 'now', return_value='2099-01-01T00:00:00+00:00'), \
                patch.object(news_archive, '_open_feed', side_effect=[feed('new-slug'), none]):
            news_archive.sync_provider('the-hacker-news')
        items = news_archive.list_news(source='the-hacker-news')['items']
        self.assertEqual([item['canonical_url'] for item in items], ['https://thehackernews.com/2025/03/new-slug.html'])

    def test_article_body_image_is_used_when_open_graph_is_a_site_logo(self):
        body = b'''<html><head><meta property="og:image" content="https://cdn.example.org/static/logo.png"></head>
        <body><header><img src="https://krebsonsecurity.com/wp-content/uploads/2021/03/kos-header.jpg"></header>
        <div id="sidebar"><img src="/b-flashpoint/1.png"></div>
        <article><div class="entry-content"><p>Text</p><img src="/icons/share.png" width="16">
        <img src="https://krebsonsecurity.com/wp-content/uploads/2026/12/story.png"></div></article></body></html>'''
        self.assertEqual(news_archive.page_images(body, 'https://krebsonsecurity.com/2026/12/a'),
                         ['https://krebsonsecurity.com/wp-content/uploads/2026/12/story.png'])

    def test_generic_image_names(self):
        for url in ['https://cert.europa.eu/files/images/certeu_home_share-v2.png',
                    'https://blog.google/static/blogv2/images/google-1000x1000.png?version=1',
                    'https://example.org/assets/logo.svg', 'https://example.org/favicon.ico',
                    'https://krebsonsecurity.com/b-flashpoint/6.png']:
            with self.subTest(url=url):
                self.assertTrue(news_archive.generic_image(url))
        for url in ['https://www.bleepstatic.com/content/hl-images/2026/12/16/redis.jpg',
                    'https://krebsonsecurity.com/wp-content/uploads/2026/12/silicon-chip.png']:
            with self.subTest(url=url):
                self.assertFalse(news_archive.generic_image(url))

    def test_banner_repeated_across_stories_is_hidden_and_rechecked(self):
        items = ''.join(f'''<item><title>Advisory {n}</title><link>https://thehackernews.com/2025/03/a{n}.html</link>
            <pubDate>Wed, 12 Mar 2025 0{n}:00:00 +0000</pubDate></item>''' for n in range(4))
        feed = f'<?xml version="1.0"?><rss version="2.0"><channel>{items}</channel></rss>'.encode()
        banner = b'<html><head><meta property="og:image" content="https://thehackernews.com/img/site-card.png"></head></html>'
        pages = [FakeFeed(banner, {'Content-Type': 'text/html'}) for _ in range(4)]
        with patch.object(news_archive, '_open_feed', side_effect=[FakeFeed(feed), *pages]):
            news_archive.sync_provider('the-hacker-news')
        listed = news_archive.list_news(source='the-hacker-news')['items']
        self.assertEqual([item['image_url'] for item in listed], [None] * 4)
        # The next sync looks again; a story that now has its own picture gets it, the rest stay empty.
        own = FakeFeed(b'<html><head><meta property="og:image" content="https://thehackernews.com/img/a3-own.jpg"></head></html>',
                       {'Content-Type': 'text/html'})
        later = [own] + [FakeFeed(banner, {'Content-Type': 'text/html'}) for _ in range(3)]
        with patch.object(news_archive, '_open_feed', side_effect=[FakeFeed(feed), *later]) as opened:
            result = news_archive.sync_provider('the-hacker-news')
        self.assertEqual((result['images'], opened.call_count), ({'checked': 4, 'found': 1}, 5))
        images = {item['title']: item['image_url'] for item in news_archive.list_news(source='the-hacker-news')['items']}
        self.assertEqual(images['Advisory 3'], 'https://thehackernews.com/img/a3-own.jpg')
        self.assertEqual({images[f'Advisory {n}'] for n in range(3)}, {None})

    def test_revised_story_has_its_image_read_again(self):
        def feed(title):
            return FakeFeed(f'''<?xml version="1.0"?><rss version="2.0"><channel><item><title>{title}</title>
              <link>https://thehackernews.com/2025/03/x.html</link><pubDate>Wed, 12 Mar 2025 09:00:00 +0000</pubDate>
              </item></channel></rss>'''.encode())
        def page(name):
            return FakeFeed(f'<html><head><meta property="og:image" content="https://thehackernews.com/img/{name}.jpg"></head></html>'.encode(),
                            {'Content-Type': 'text/html'})
        with patch.object(news_archive, '_open_feed', side_effect=[feed('First headline'), page('first')]):
            news_archive.sync_provider('the-hacker-news')
        with patch.object(news_archive, '_open_feed', side_effect=[feed('Updated headline'), page('updated')]):
            news_archive.sync_provider('the-hacker-news')
        item = news_archive.list_news(source='the-hacker-news')['items'][0]
        self.assertEqual(item['image_url'], 'https://thehackernews.com/img/updated.jpg')

if __name__ == '__main__':
    unittest.main()
