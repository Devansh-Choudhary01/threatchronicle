"""Metadata-only public news feeds, with bounded fetches and persistent source state."""
import hashlib
import html
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

import intelligence as intel
from sync_runtime import RequestDeadline, bounded_request, response_chunks

MAX_FEED_BYTES = 4 * 1024 * 1024
MAX_FEED_ENTRIES = 100
REQUEST_TIMEOUT = 12
MAX_RETRIES = 2
USER_AGENT = 'ThreatChronicle/0.1 (public RSS/Atom metadata reader)'
SORTS = {
    'newest': "CASE WHEN n.published_at IS NULL THEN 1 ELSE 0 END,n.published_at DESC,n.id",
    'oldest': "CASE WHEN n.published_at IS NULL THEN 1 ELSE 0 END,n.published_at ASC,n.id",
    'updated': "n.updated_at DESC,n.id",
}


@dataclass(frozen=True)
class Provider:
    id: str
    name: str
    endpoint: str
    feed_format: str
    allowed_hosts: tuple
    attribution: str
    terms_url: str
    access_note: str
    enabled: bool = True
    initial_status: str = 'pending'
    initial_detail: str = 'No retrieval has been attempted.'


PROVIDERS = (
    Provider(
        'microsoft-security', 'Microsoft Security Blog',
        'https://www.microsoft.com/en-us/security/blog/feed/', 'rss',
        ('microsoft.com',),
        'Microsoft Security Blog', 'https://www.microsoft.com/en-us/legal/terms-of-use',
        'Public RSS. Retain headline and publication metadata only; link to Microsoft. Recheck reuse terms before hosted redistribution.',
    ),
    Provider(
        'msrc', 'Microsoft Security Response Center',
        'https://api.msrc.microsoft.com/update-guide/rss', 'rss',
        ('msrc.microsoft.com', 'microsoft.com'),
        'Microsoft Security Response Center', 'https://www.microsoft.com/en-us/legal/terms-of-use',
        'Public Security Update Guide RSS. Retain headline and publication metadata only; a vulnerability notice does not establish an incident.',
    ),
    Provider(
        'cert-eu', 'CERT-EU', 'https://cert.europa.eu/publications/security-advisories-rss',
        'rss', ('cert.europa.eu',), 'CERT-EU',
        'https://www.cert.europa.eu/legal-notice',
        'Public RSS. CERT-EU states that eligible material is reusable under CC BY 4.0 with attribution; third-party material may be excluded.',
    ),
    Provider(
        'google-security', 'Google Security Blog',
        'https://feeds.feedburner.com/GoogleOnlineSecurityBlog', 'atom',
        ('feeds.feedburner.com', 'security.googleblog.com', 'blog.google', 'googleblog.com'),
        'Google Security Blog', 'https://policies.google.com/terms',
        'The official Google Security Blog RSS URL redirects to this FeedBurner feed over HTTP; the published FeedBurner endpoint was verified over HTTPS. Metadata-only listing; rights remain with Google or its licensors.',
    ),
    Provider(
        'the-hacker-news', 'The Hacker News',
        'https://feeds.feedburner.com/TheHackersNews', 'rss',
        ('thehackernews.com',),
        'The Hacker News', 'https://thehackernews.com/p/about-us.html',
        'Public RSS. Metadata-only listing with publisher attribution and an original-article link; no article text is retained.',
    ),
    Provider(
        'bleepingcomputer', 'BleepingComputer',
        'https://www.bleepingcomputer.com/feed/', 'rss',
        ('bleepingcomputer.com',),
        'BleepingComputer', 'https://www.bleepingcomputer.com/about/',
        'Public RSS. Metadata-only listing with publisher attribution and an original-article link; no article text is retained.',
    ),
    Provider(
        'krebs', 'KrebsOnSecurity', 'https://krebsonsecurity.com/feed/', 'rss',
        ('krebsonsecurity.com',),
        'KrebsOnSecurity', 'https://krebsonsecurity.com/feed/',
        'Public RSS. Metadata-only listing with publisher attribution and an original-article link; no article text is retained.',
    ),
    Provider(
        'cisa', 'CISA Cybersecurity Advisories',
        'https://www.cisa.gov/news-events/cybersecurity-advisories/rss.xml', 'rss',
        ('cisa.gov',),
        'Cybersecurity and Infrastructure Security Agency',
        'https://www.cisa.gov/',
        'Automatic retrieval is disabled after the public feed returned HTTP 403. No proxy or access-control workaround is used.',
        False, 'blocked', 'Bounded public-feed check returned HTTP 403 on 2026-12-05; automatic retries are disabled.',
    ),
    Provider(
        'cert-in', 'CERT-In Advisories',
        'https://www.cert-in.org.in/s2cMainServlet?pageid=PUBWEL01', 'html',
        ('cert-in.org.in',),
        'Indian Computer Emergency Response Team',
        'https://www.cert-in.org.in/',
        'The public page is HTML rather than an RSS/Atom feed; no supported feed or redistribution terms were verified.',
        False, 'unsupported', 'The public advisory index is HTML; automated news ingestion is not enabled.',
    ),
    Provider(
        'cisco-talos', 'Cisco Talos',
        'https://blog.talosintelligence.com/rss/', 'rss',
        ('blog.talosintelligence.com',),
        'Cisco Talos', 'https://www.cisco.com/c/en/us/about/legal/terms-conditions.html',
        'The feed is publicly reachable, but Cisco site terms restrict bots/crawling. Automatic retrieval is disabled pending permission.',
        False, 'rights_review', 'Automatic retrieval is disabled pending clarification of the publisher terms.',
    ),
)
PROVIDER_BY_ID = {provider.id: provider for provider in PROVIDERS}
ACTIVE_PROVIDER_IDS = tuple(provider.id for provider in PROVIDERS if provider.enabled)


class _TextOnly(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.hidden = 0

    def handle_starttag(self, tag, attrs):
        if tag.lower() in ('script', 'style'):
            self.hidden += 1

    def handle_endtag(self, tag):
        if tag.lower() in ('script', 'style') and self.hidden:
            self.hidden -= 1

    def handle_data(self, data):
        if not self.hidden:
            self.parts.append(data)


def _plain_text(value, maximum):
    parser = _TextOnly()
    parser.feed(html.unescape(str(value or '')))
    text = ' '.join(' '.join(parser.parts).split())
    return text[:maximum].strip()


def _host_allowed(host, allowed_hosts):
    host = (host or '').lower().rstrip('.')
    if not host or host == 'localhost' or host.endswith('.localhost'):
        return False
    for domain in allowed_hosts:
        domain = domain.lower()
        if host == domain or host.endswith('.' + domain):
            return True
    return False


def canonical_url(value, provider):
    if not isinstance(value, str) or len(value) > 2048 or '\\' in value:
        return None
    try:
        parts = urlsplit(value.strip())
        host = (parts.hostname or '').lower().rstrip('.')
        if (parts.scheme.lower() not in ('http', 'https')
                or not _host_allowed(host, provider.allowed_hosts)
                or parts.username is not None or parts.password is not None
                or parts.port not in (None, 80, 443)):
            return None
        path = re.sub(r'/+', '/', parts.path or '/')
        if path != '/':
            path = path.rstrip('/')
        query = [
            (key, val) for key, val in parse_qsl(parts.query, keep_blank_values=True)
            if not key.lower().startswith('utm_')
            and key.lower() not in {'fbclid', 'gclid', 'mc_cid', 'mc_eid', 'ref_src'}
        ]
        return urlunsplit(('https', host, path, urlencode(sorted(query)), ''))
    except (ValueError, UnicodeError):
        return None


def _source_text(element, names):
    wanted = {name.lower() for name in names}
    for child in list(element):
        if child.tag.rsplit('}', 1)[-1].lower() in wanted:
            return ''.join(child.itertext()).strip()
    return ''


def _parse_timestamp(value):
    if not value:
        return None
    try:
        try:
            parsed = parsedate_to_datetime(value)
        except (TypeError, ValueError, OverflowError):
            parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
        if parsed.tzinfo is None:
            return None
        return parsed.astimezone(timezone.utc).isoformat(timespec='seconds')
    except (TypeError, ValueError, OverflowError):
        return None


_NEWS_CATEGORY_RULES = (
    ('Vulnerability advisories', re.compile(r'\b(cve-[0-9]{4}-[0-9]+|vulnerabilit(?:y|ies)|security advisory|security update|patch)\b', re.I)),
    ('Threat research', re.compile(r'\b(research|threat intelligence|campaign|analysis|attribution)\b', re.I)),
    ('Cyberattacks', re.compile(r'\b(attack|breach|hacked|ransomware|incident|cyberattack|malware)\b', re.I)),
    ('Data breaches', re.compile(r'\b(data breach|data theft|data leak|exfiltrat)\b', re.I)),
    ('Malware', re.compile(r'\b(malware|ransomware|trojan|botnet|spyware)\b', re.I)),
    ('Guidance and policy', re.compile(r'\b(guidance|advisory|bulletin|mitigation|policy)\b', re.I)),
)


def _categories(title, source_categories):
    categories = []
    seen = set()
    for raw in source_categories:
        category = _plain_text(raw, 80)
        if category and category.casefold() not in seen:
            categories.append(category)
            seen.add(category.casefold())
    if not categories:
        for category, pattern in _NEWS_CATEGORY_RULES:
            if pattern.search(title):
                categories.append(category)
    return categories[:6]


def _parse_feed(body, provider):
    if len(body) > MAX_FEED_BYTES:
        raise ValueError('Feed exceeds the 4 MiB response limit')
    if re.search(br'<!DOCTYPE|<!ENTITY', body, re.I):
        raise ValueError('DTD and entity declarations are not accepted')
    try:
        root = ET.fromstring(body)
    except ET.ParseError as exc:
        raise ValueError('Feed XML is invalid') from exc
    root_name = root.tag.rsplit('}', 1)[-1].lower()
    if provider.feed_format == 'atom' and root_name != 'feed':
        raise ValueError('Expected an Atom feed')
    if provider.feed_format == 'rss' and root_name not in ('rss', 'rdf'):
        raise ValueError('Expected an RSS feed')

    entries = [
        node for node in root.iter()
        if node.tag.rsplit('}', 1)[-1].lower() in ('item', 'entry')
    ][:MAX_FEED_ENTRIES]
    parsed = []
    for node in entries:
        title = _plain_text(_source_text(node, ('title',)), 500)
        raw_link = _source_text(node, ('link',))
        if not raw_link:
            for child in list(node):
                if child.tag.rsplit('}', 1)[-1].lower() == 'link':
                    raw_link = child.attrib.get('href', '')
                    if child.attrib.get('rel', 'alternate') == 'alternate':
                        break
        link = canonical_url(raw_link, provider)
        if not title or not link:
            continue
        categories = [
            category for category in (
                child.attrib.get('term') or ''.join(child.itertext()).strip()
                for child in list(node)
                if child.tag.rsplit('}', 1)[-1].lower() == 'category'
            ) if category
        ]
        categories = _categories(title, categories)
        published = _parse_timestamp(_source_text(node, ('pubDate', 'published', 'date')))
        updated = _parse_timestamp(_source_text(node, ('updated', 'modified', 'lastBuildDate')))
        parsed.append({
            'url': link, 'title': title, 'published_at': published,
            'source_updated_at': updated, 'categories': categories,
        })
    return parsed


class _SafeRedirect(HTTPRedirectHandler):
    def __init__(self, provider):
        super().__init__()
        self.provider = provider

    def redirect_request(self, request, response, code, message, headers, new_url):
        try:
            parts = urlsplit(new_url)
            host = parts.hostname
            port = parts.port
        except ValueError:
            parts, host, port = None, None, None
        if (parts is None or parts.scheme.lower() != 'https' or port not in (None, 443)
                or not _host_allowed(host, self.provider.allowed_hosts)):
            raise URLError('Redirect outside the publisher domain was blocked')
        return super().redirect_request(request, response, code, message, headers, new_url)


def _open_feed(request, provider, timeout):
    return build_opener(_SafeRedirect(provider)).open(request, timeout=timeout)


def initialize_sources():
    stamp = intel.now()
    with intel.connect() as connection:
        for provider in PROVIDERS:
            connection.execute(
                '''INSERT OR IGNORE INTO news_sources
                (id,name,endpoint,feed_format,attribution,terms_url,access_note,enabled,status,detail,updated_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,?)''',
                (provider.id, provider.name, provider.endpoint, provider.feed_format,
                 provider.attribution, provider.terms_url, provider.access_note,
                 int(provider.enabled), provider.initial_status, provider.initial_detail, stamp),
            )
            connection.execute(
                '''UPDATE news_sources SET name=?,endpoint=?,feed_format=?,attribution=?,
                terms_url=?,access_note=?,enabled=?,updated_at=? WHERE id=?''',
                (provider.name, provider.endpoint, provider.feed_format, provider.attribution,
                 provider.terms_url, provider.access_note, int(provider.enabled), stamp, provider.id),
            )


def _validators(provider_id):
    with intel.connect() as connection:
        row = connection.execute(
            'SELECT etag,last_modified FROM news_sources WHERE id=?', (provider_id,)
        ).fetchone()
        return (row['etag'], row['last_modified']) if row else (None, None)


def _source_failure(provider_id, attempt_time, detail, status='failed'):
    with intel.connect() as connection:
        connection.execute(
            'UPDATE news_sources SET status=?,last_attempt=?,detail=?,updated_at=? WHERE id=?',
            (status, attempt_time, detail[:500], intel.now(), provider_id),
        )


def _failure_detail(error):
    if isinstance(error, intel.RetryDeferred):
        return intel.source_error(error)
    if isinstance(error, HTTPError):
        return f'HTTP {error.code}'
    if isinstance(error, RequestDeadline):
        return 'HTTP request deadline exceeded'
    if isinstance(error, TimeoutError) or (isinstance(error, URLError) and isinstance(error.reason, TimeoutError)):
        return 'Request timed out'
    if isinstance(error, URLError):
        return 'Network retrieval failed'
    if isinstance(error, ValueError):
        return str(error)
    return type(error).__name__


def _save_items(provider, items, etag, last_modified, attempted):
    stamp = intel.now()
    added = changed = duplicates = 0
    seen = set()
    with intel.connect() as connection:
        for item in items:
            url = item['url']
            if url in seen:
                duplicates += 1
                continue
            seen.add(url)
            digest = hashlib.sha256(json.dumps(
                {'title': item['title'], 'published_at': item['published_at'],
                 'source_updated_at': item['source_updated_at'], 'categories': item['categories']},
                sort_keys=True, ensure_ascii=False, separators=(',', ':'),
            ).encode('utf-8')).hexdigest()
            existing = connection.execute(
                'SELECT id,source_id,content_hash,revision FROM news_items WHERE canonical_url=?',
                (url,),
            ).fetchone()
            if existing and existing['source_id'] != provider.id:
                duplicates += 1
                continue
            item_id = hashlib.sha256(url.encode('utf-8')).hexdigest()
            if existing is None:
                connection.execute(
                    '''INSERT INTO news_items
                    (id,canonical_url,source_id,title,published_at,source_updated_at,retrieved_at,
                    revision,content_hash,created_at,updated_at)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?)''',
                    (item_id, url, provider.id, item['title'], item['published_at'],
                     item['source_updated_at'], stamp, 1, digest, stamp, stamp),
                )
                added += 1
            else:
                changed += digest != existing['content_hash']
                connection.execute(
                    '''UPDATE news_items SET title=?,published_at=COALESCE(?,published_at),
                    source_updated_at=COALESCE(?,source_updated_at),retrieved_at=?,
                    revision=revision+?,content_hash=?,updated_at=? WHERE id=?''',
                    (item['title'], item['published_at'], item['source_updated_at'], stamp,
                     int(digest != existing['content_hash']), digest, stamp, existing['id']),
                )
                item_id = existing['id']
                connection.execute('DELETE FROM news_item_categories WHERE item_id=?', (item_id,))
            connection.executemany(
                'INSERT OR IGNORE INTO news_item_categories(item_id,category) VALUES(?,?)',
                [(item_id, category) for category in item['categories']],
            )
        count = connection.execute(
            'SELECT COUNT(*) FROM news_items WHERE source_id=?', (provider.id,)
        ).fetchone()[0]
        detail = f'Feed checked; {len(items)} valid entries, {added} new, {changed} revised, {duplicates} duplicates.'
        connection.execute(
            '''UPDATE news_sources SET status='success',last_attempt=?,last_success=?,detail=?,
            etag=COALESCE(?,etag),last_modified=COALESCE(?,last_modified),item_count=?,updated_at=?
            WHERE id=?''',
            (attempted, stamp, detail, etag, last_modified, count, stamp, provider.id),
        )
    return {'provider': provider.id, 'status': 'success', 'read': len(items),
            'added': added, 'revised': changed, 'duplicates': duplicates}


@intel.exclusive_sync
def sync_provider(provider_id):
    provider = PROVIDER_BY_ID.get(provider_id)
    if provider is None:
        raise ValueError('Unknown news provider')
    initialize_sources()
    if not provider.enabled:
        return {'provider': provider_id, 'status': 'skipped', 'reason': 'Provider is disabled by source-access policy.'}

    attempted = intel.now()
    etag, last_modified = _validators(provider_id)
    headers = {'User-Agent': USER_AGENT, 'Accept': 'application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9'}
    if etag:
        headers['If-None-Match'] = etag
    if last_modified:
        headers['If-Modified-Since'] = last_modified
    request = Request(provider.endpoint, headers=headers)
    def fetch(cancelled):
        with _open_feed(request, provider, REQUEST_TIMEOUT) as response:
            body = b''.join(response_chunks(response, MAX_FEED_BYTES + 1, cancelled))
            return body,response.headers.get('ETag'),response.headers.get('Last-Modified')

    try:
        body,new_etag,new_last_modified=intel.retry_request(
            lambda: bounded_request(fetch, 15), provider='news:'+provider_id,
            attempts=MAX_RETRIES+1,base_delay=0.5,max_delay=15)
        items = _parse_feed(body, provider)
        return _save_items(provider, items, new_etag, new_last_modified, attempted)
    except (OSError, ValueError, ET.ParseError, URLError) as error:
        if isinstance(error,HTTPError) and error.code==304:
            stamp=intel.now()
            with intel.connect() as connection:
                connection.execute("""UPDATE news_sources SET status='not_modified',last_attempt=?,
                    last_success=?,detail='Publisher returned HTTP 304; feed is unchanged.',updated_at=? WHERE id=?""",
                    (attempted,stamp,stamp,provider_id))
            return {'provider':provider_id,'status':'not_modified','read':0,'added':0,'revised':0,'duplicates':0}
        detail = _failure_detail(error)
        _source_failure(provider_id, attempted, detail)
        return {'provider': provider_id, 'status': 'failed', 'reason': detail}


@intel.exclusive_sync
def sync_news(provider_id=None):
    initialize_sources()
    selected = (provider_id,) if provider_id else ACTIVE_PROVIDER_IDS
    results = []
    for source_id in selected:
        try:
            results.append(sync_provider(source_id))
        except Exception as error:
            results.append({'provider': source_id, 'status': 'failed', 'reason': intel.source_error(error)})
    return {'attempted': len(results), 'failed': sum(result['status'] == 'failed' for result in results),
            'results': results, 'completed_at': intel.now()}


def news_sources():
    initialize_sources()
    with intel.connect() as connection:
        rows = [dict(row) for row in connection.execute(
            '''SELECT s.id,s.name,s.endpoint,s.feed_format,s.attribution,s.terms_url,s.access_note,
            s.enabled,s.status,s.last_attempt,s.last_success,s.detail,s.item_count,
            (SELECT COUNT(*) FROM news_items n WHERE n.source_id=s.id) AS stored_items
            FROM news_sources s ORDER BY s.name'''
        )]
    for row in rows:
        row['enabled'] = bool(row['enabled'])
    return rows


def news_coverage():
    initialize_sources()
    with intel.connect() as connection:
        total = connection.execute('SELECT COUNT(*) FROM news_items').fetchone()[0]
        categories = [dict(row) for row in connection.execute(
            '''SELECT category,COUNT(DISTINCT item_id) AS count FROM news_item_categories
            GROUP BY category ORDER BY category'''
        )]
        bounds = connection.execute(
            'SELECT MAX(published_at),MAX(retrieved_at) FROM news_items'
        ).fetchone()
    sources = news_sources()
    return {'total': total, 'categories': categories, 'sources': sources,
            'latest_publication': bounds[0], 'latest_retrieval': bounds[1]}


def list_news(*, q='', source='', category='', year='', page=1, limit=20, sort='newest', start='', end=''):
    if sort not in SORTS:
        raise ValueError('Invalid news ordering')
    if source and source not in PROVIDER_BY_ID:
        raise ValueError('Unknown news source')
    if year and not re.fullmatch(r'[0-9]{4}', year):
        raise ValueError('Invalid news publication year')
    if category and len(category) > 80:
        raise ValueError('Invalid news category')
    if not 1 <= page <= 10000 or not 1 <= limit <= 50:
        raise ValueError('Invalid news pagination')
    clauses, arguments = [], []
    if q:
        term = '%' + q.replace('!', '!!').replace('%', '!%').replace('_', '!_') + '%'
        clauses.append("(lower(n.title) LIKE lower(?) ESCAPE '!')")
        arguments.append(term)
    if source:
        clauses.append('n.source_id=?')
        arguments.append(source)
    if category:
        clauses.append('EXISTS (SELECT 1 FROM news_item_categories nc WHERE nc.item_id=n.id AND nc.category=?)')
        arguments.append(category)
    if year:
        clauses.append("substr(n.published_at,1,4)=?")
        arguments.append(year)
    if start:
        clauses.append('n.published_at>=?')
        arguments.append(start)
    if end:
        clauses.append('n.published_at<?')
        arguments.append(end+'T24')
    where = ' WHERE ' + ' AND '.join(clauses) if clauses else ''
    order = SORTS[sort]
    with intel.connect() as connection:
        connection.execute('BEGIN')
        total = connection.execute(
            'SELECT COUNT(*) FROM news_items n' + where, arguments
        ).fetchone()[0]
        rows = connection.execute(
            '''SELECT n.id,n.source_id,s.name AS publisher,n.canonical_url,n.title,
            n.published_at,n.source_updated_at,n.retrieved_at,n.revision
            FROM news_items n JOIN news_sources s ON s.id=n.source_id''' + where
            + f' ORDER BY {order} LIMIT ? OFFSET ?',
            arguments + [limit, (page - 1) * limit],
        ).fetchall()
        items = []
        for row in rows:
            item = dict(row)
            item['categories'] = [category_row[0] for category_row in connection.execute(
                'SELECT category FROM news_item_categories WHERE item_id=? ORDER BY category',
                (item['id'],),
            )]
            items.append(item)
    return {'items': items, 'total': total, 'page': page, 'limit': limit}
