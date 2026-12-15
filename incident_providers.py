"""Bounded public-source discovery providers for incident candidates."""
import json
import re
import hashlib
from email.utils import parsedate_to_datetime
from urllib.error import HTTPError
from urllib.parse import urlsplit
from xml.etree import ElementTree
from datetime import datetime
from html.parser import HTMLParser
from urllib.parse import parse_qs,urljoin
from urllib.request import Request, HTTPRedirectHandler, build_opener

import incident_archive as archive
import intelligence as intel
from sync_runtime import bounded_request, response_chunks

CISA_ADVISORY_INDEX = 'https://www.cisa.gov/index/advisories'
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
SOCKET_TIMEOUT = 12
REQUEST_DEADLINE = 15


class FixedEndpoint(HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        return None


urlopen=build_opener(FixedEndpoint()).open


class CisaAdvisoryProvider:
    name = 'CISA'

    def fetch(self):
        request = Request(
            CISA_ADVISORY_INDEX,
            headers={'Accept': 'application/json', 'User-Agent': 'ThreatChronicle/1.0'},
        )
        def retrieve(cancelled):
            with urlopen(request, timeout=SOCKET_TIMEOUT) as response:
                if response.geturl() != CISA_ADVISORY_INDEX:
                    raise ValueError('CISA advisory index redirected unexpectedly')
                return b''.join(response_chunks(response, MAX_RESPONSE_BYTES + 1, cancelled))

        raw = bounded_request(retrieve, REQUEST_DEADLINE)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ValueError('CISA advisory index exceeded the response-size limit')
        data = json.loads(raw)
        if not isinstance(data, list):
            raise ValueError('CISA advisory index returned an unexpected response')

        candidates = []
        seen_urls = set()
        for item in data:
            if not isinstance(item, dict):
                continue
            path = item.get('path')
            if not isinstance(path, str) or not re.fullmatch(
                r'/news-events/(?:alerts|cybersecurity-advisories)/[A-Za-z0-9/_-]+', path
            ):
                continue
            source_url = 'https://www.cisa.gov' + path
            if not archive.valid_evidence_url(source_url) or source_url in seen_urls:
                continue
            parser = _TeaserParser()
            parser.feed(item.get('teaser_html', ''))
            title = parser.title()
            if not title:
                continue
            seen_urls.add(source_url)
            candidates.append({
                'source_url': source_url,
                'source_title': title[:300],
                'published_at': _published_date(item.get('field_release_date'), item.get('teaser_html', '')),
            })
        if not candidates: raise ValueError('No recognizable CISA entries')
        return candidates


class _TeaserParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self._inside_title = False
        self._title_parts = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == 'h3':
            self._inside_title = True

    def handle_endtag(self, tag):
        if tag.lower() == 'h3':
            self._inside_title = False

    def handle_data(self, data):
        if self._inside_title:
            self._title_parts.append(data)

    def title(self):
        return ' '.join(' '.join(self._title_parts).split())


def _published_date(field_release_date, teaser_html):
    match = re.search(r'<time\b[^>]*\bdatetime=["\']([^"\']+)', teaser_html, re.I)
    candidate = match.group(1) if match else field_release_date
    if not isinstance(candidate, str):
        return None
    try:
        if re.fullmatch(r'[0-9]{4}', candidate):
            return None
        return datetime.fromisoformat(candidate.replace('Z', '+00:00')).date().isoformat()
    except ValueError:
        return None


FEEDS = {
    'CERT-In': ('https://www.cert-in.org.in/s2cMainServlet?pageid=PUBWEL01', {'www.cert-in.org.in'}),
    'CISA RSS': ('https://www.cisa.gov/cybersecurity-advisories/all.xml', {'www.cisa.gov'}),
    'MSRC': ('https://api.msrc.microsoft.com/update-guide/rss', {'msrc.microsoft.com','www.microsoft.com'}),
    'CERT-EU': ('https://cert.europa.eu/publications/security-advisories-rss', {'cert.europa.eu'}),
    'Microsoft Threat Intelligence': ('https://www.microsoft.com/en-us/security/blog/topic/threat-intelligence/feed/', {'www.microsoft.com'}),
}

class FeedProvider:
    def __init__(self,name):
        self.name=name
        self.endpoint,self.hosts=FEEDS[name]
        self.checkpoint={}

    def parse(self,raw):
        if self.name=='CERT-In':
            parser=CertInIndex()
            parser.feed(raw.decode('utf8','replace'))
            if not parser.entries:raise ValueError('CERT-In advisory identifiers unavailable')
            return list(parser.entries.values())
        if b'<!DOCTYPE' in raw.upper() or b'<!ENTITY' in raw.upper() or b'\x00' in raw:
            raise ValueError('Unsupported XML')
        root=ElementTree.fromstring(raw)
        nodes=root.findall('./channel/item')+root.findall('{http://www.w3.org/2005/Atom}entry')
        return self.items(nodes)

    def items(self,nodes):
        rows={}
        for node in nodes:
            link=node.find('{*}link')
            if link is None:continue
            url=(link.get('href') or link.text or '').strip().split('#',1)[0]
            title=' '.join((node.findtext('{*}title') or '').split())[:300]
            if not title or not archive.valid_evidence_url(url) or urlsplit(url).hostname not in self.hosts:continue
            stamp=node.findtext('{*}pubDate') or node.findtext('{*}published') or node.findtext('{*}updated')
            day=None
            if stamp:
                try: day=datetime.fromisoformat(stamp.replace('Z','+00:00')).date()
                except ValueError:
                    try:day=parsedate_to_datetime(stamp).date()
                    except (ValueError,TypeError,OverflowError):pass
            rows[url]={'source_url':url,'source_title':title,'published_at':str(day) if day else None}
        if not rows:raise ValueError('No recognized feed entries')
        return list(rows.values())

    def fetch(self):
        with intel.connect() as db:
            previous=db.execute("SELECT detail FROM incident_provider_runs WHERE provider=? AND status='ok' ORDER BY id DESC LIMIT 1",(self.name,)).fetchone()
        cursor=json.loads(previous[0]).get('checkpoint',{}) if previous else {}
        headers={'User-Agent':'ThreatChronicle/1.0','Accept':'text/html' if self.name=='CERT-In' else 'application/rss+xml,application/atom+xml,application/xml,text/xml'}
        if cursor.get('etag'):headers['If-None-Match']=cursor['etag']
        if cursor.get('modified'):headers['If-Modified-Since']=cursor['modified']
        def retrieve(cancelled):
            with urlopen(Request(self.endpoint,headers=headers),timeout=SOCKET_TIMEOUT) as response:
                if response.geturl()!=self.endpoint:raise ValueError('Unexpected redirect')
                if self.name=='MSRC':
                    # SUG publishes a large descending feed. Bound the discovery window
                    # to the first 100 complete entries, even when the archive grows.
                    parser=ElementTree.XMLPullParser(events=('end',))
                    nodes=[]
                    digest=hashlib.sha256()
                    tail=b''
                    size=0
                    for chunk in response_chunks(response, MAX_RESPONSE_BYTES + 1, cancelled):
                        size += len(chunk)
                        if size > MAX_RESPONSE_BYTES:raise ValueError('Microsoft discovery window exceeded size limit')
                        prefix=(tail+chunk).upper()
                        if b'<!DOCTYPE' in prefix or b'<!ENTITY' in prefix or b'\x00' in prefix:raise ValueError('Unsupported XML')
                        tail=chunk[-12:]
                        digest.update(chunk)
                        parser.feed(chunk)
                        nodes.extend(node for _,node in parser.read_events() if node.tag=='item')
                        if len(nodes)>=100:break
                    else:parser.close()
                    entries=self.items(nodes[:100])
                    return entries, {'etag':response.headers.get('ETag'),'modified':response.headers.get('Last-Modified'),'sha256':digest.hexdigest()}
                raw=b''.join(response_chunks(response, MAX_RESPONSE_BYTES + 1, cancelled))
                if len(raw)>MAX_RESPONSE_BYTES:raise ValueError('Feed exceeded limit')
                return raw, {'etag':response.headers.get('ETag'),'modified':response.headers.get('Last-Modified'),'sha256':hashlib.sha256(raw).hexdigest()}

        try:
            data, self.checkpoint = bounded_request(retrieve, REQUEST_DEADLINE)
        except HTTPError as exc:
            if exc.code!=304 or not cursor:raise
            self.checkpoint=cursor
            return []
        if self.checkpoint['sha256']==cursor.get('sha256'):return []
        return data if self.name=='MSRC' else self.parse(data)

class CertInIndex(HTMLParser):
    def __init__(self):
        super().__init__()
        self.entries={}

    def handle_starttag(self,tag,attrs):
        if tag!='a':return
        endpoint=FEEDS['CERT-In'][0]
        parts=urlsplit(urljoin(endpoint,dict(attrs).get('href') or ''))
        params=parse_qs(parts.query)
        code=params.get('VLCODE',[''])[0].strip()
        if (parts.scheme!='https' or parts.netloc!='www.cert-in.org.in' or parts.path!='/s2cMainServlet'
            or params.get('pageid')!=['PUBVLNOTES02'] or not re.fullmatch(r'CIAD-[0-9]{4}-[0-9]{4}',code)):
            return
        url='https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE='+code
        self.entries[code]={'source_title':'CERT-In Advisory '+code,'source_url':url,'published_at':None}

@intel.exclusive_sync
def discover(provider=None):
    source = provider or CisaAdvisoryProvider()
    started = intel.now()
    try:
        candidates=intel.retry_request(source.fetch,provider='incident:'+source.name,attempts=3,max_delay=15)
        return archive.record_provider_run(source.name, started, candidates=candidates,checkpoint=getattr(source,'checkpoint',{}))
    except Exception as exc:
        archive.record_provider_run(source.name, started, error=exc)
        raise
