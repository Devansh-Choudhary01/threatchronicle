import argparse
import hashlib
import hmac
import ipaddress
import json
import os
import queue
import re
import threading
import time
from collections import deque
from datetime import date
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
import incident_archive as incidents
import incident_providers
import ai_engine
import categorization
import news_archive
import research_archive
import sync_manager

import intelligence as intel

ROOT = Path(__file__).resolve().parent
WEB = ROOT / 'web'
QUERY_KEYS = {'q','severity','known','important','category','year','page','limit','start','end','vendor','product','cwe','sort','compact'}
INCIDENT_QUERY_KEYS = {'q','category','year','sector','after','before','page','limit','cve'}
NEWS_QUERY_KEYS = {'q','source','category','year','page','limit','sort','start','end'}
MAX_REQUEST_LINE = 8192

def validate_server_configuration():
    environment=intel.validate_runtime_configuration()
    if environment=='production':
        raise ValueError('server.py is a loopback development server; production hosting is not implemented')
    if environment=='test' and os.getenv('TC_OFFLINE')!='1':
        raise ValueError('TC_ENV=test requires TC_OFFLINE=1 for the HTTP server')
    token=os.getenv('TC_ADMIN_TOKEN','').strip()
    if token and len(token)<32:
        raise ValueError('TC_ADMIN_TOKEN must contain at least 32 characters')
    return environment

def admin_authorized(authorization,token=None):
    expected=(os.getenv('TC_ADMIN_TOKEN','') if token is None else token).strip()
    return bool(expected) and hmac.compare_digest(authorization or '', 'Bearer '+expected)


def filters(query):
    params = parse_qs(query, keep_blank_values=True, max_num_fields=len(QUERY_KEYS), strict_parsing=True)
    if set(params)-QUERY_KEYS or any(len(v)!=1 for v in params.values()):
        raise ValueError('Unsupported or duplicate parameter')
    values = {k:v[0] for k,v in params.items()}
    for k,v in values.items():
        if len(v)>150 or any(ord(ch)<32 for ch in v):
            raise ValueError('Invalid filter text')
    for k,default,maximum in [('page',1,100000),('limit',24,100)]:
        raw=values.get(k,str(default))
        if not re.fullmatch(r'[0-9]{1,6}',raw) or not 1<=int(raw)<=maximum:
            raise ValueError('Invalid pagination')
        values[k]=int(raw)
    for k in ('known','compact'):
        raw=values.get(k,'0')
        if raw not in ('0','1'): raise ValueError('Expected 0 or 1')
        values[k]=raw=='1'
    raw=values.get('important','0')
    if raw not in ('0','1'): raise ValueError('Expected 0 or 1')
    values['important']=raw=='1'
    for k in ('start','end'):
        if values.get(k):
            if not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}',values[k]): raise ValueError('Invalid date')
            date.fromisoformat(values[k])
    if values.get('start') and values.get('end') and values['start']>values['end']:
        raise ValueError('Invalid date range')
    if values.get('cwe') and not re.fullmatch(r'CWE-[0-9]+',values['cwe'],re.I):
        raise ValueError('Invalid CWE')
    if values.get('category') and values['category'] not in categorization.VULNERABILITY_CATEGORIES:
        raise ValueError('Unknown vulnerability category')
    if values.get('year'):
        if not re.fullmatch(r'[0-9]{4}',values['year']) or values.get('start') or values.get('end'):
            raise ValueError('Invalid or conflicting publication year')
        year=int(values.pop('year'))
        values['start']=date(year,1,1).isoformat()
        values['end']=date(year,12,31).isoformat()
    values['severity']=values.get('severity','').upper()
    if values['severity'] not in ('','CRITICAL','HIGH','MEDIUM','LOW','NONE','UNSCORED') or values.get('sort','published') not in intel.SORTS:
        raise ValueError('Invalid severity or sort order')
    return values


def incident_filters(query):
    params=parse_qs(query,keep_blank_values=True,max_num_fields=len(INCIDENT_QUERY_KEYS),strict_parsing=True)
    if set(params)-INCIDENT_QUERY_KEYS or any(len(values)!=1 for values in params.values()):
        raise ValueError('Unsupported or duplicate incident parameter')
    values={key:value[0] for key,value in params.items()}
    if any(len(value)>150 or any(ord(char)<32 for char in value) for value in values.values()):
        raise ValueError('Invalid incident filter text')
    for key,default,maximum in (('page',1,10000),('limit',12,50)):
        raw=values.get(key,str(default))
        if not re.fullmatch(r'[0-9]{1,5}',raw) or not 1<=int(raw)<=maximum:
            raise ValueError('Invalid incident pagination')
        values[key]=int(raw)
    year=values.get('year','')
    if year and not re.fullmatch(r'[0-9]{4}',year):
        raise ValueError('Invalid incident year')
    if values.get('category') and values['category'] not in categorization.INCIDENT_CATEGORIES:
        raise ValueError('Unknown incident category')
    for key in ('after','before'):
        if values.get(key):
            research_archive.date_bound(values[key])
    if values.get('after') and values.get('before') and values['after']>values['before']:
        raise ValueError('Reversed occurrence range')
    if values.get('cve') and not intel.CVE_RE.fullmatch(values['cve']):
        raise ValueError('Invalid related CVE')
    return values


def news_filters(query):
    params=parse_qs(query,keep_blank_values=True,max_num_fields=len(NEWS_QUERY_KEYS),strict_parsing=True)
    if set(params)-NEWS_QUERY_KEYS or any(len(values)!=1 for values in params.values()):
        raise ValueError('Unsupported or duplicate news parameter')
    values={key:value[0] for key,value in params.items()}
    if any(len(value)>150 or any(ord(char)<32 for char in value) for value in values.values()):
        raise ValueError('Invalid news filter text')
    for key,default,maximum in (('page',1,10000),('limit',20,50)):
        raw=values.get(key,str(default))
        if not re.fullmatch(r'[0-9]{1,5}',raw) or not 1<=int(raw)<=maximum:
            raise ValueError('Invalid news pagination')
        values[key]=int(raw)
    if values.get('year') and not re.fullmatch(r'[0-9]{4}',values['year']):
        raise ValueError('Invalid news publication year')
    for key in ('start','end'):
        if values.get(key): research_archive.date_bound(values[key])
    if values.get('start') and values.get('end') and values['start']>values['end']:
        raise ValueError('Reversed publication range')
    if values.get('source') and values['source'] not in news_archive.PROVIDER_BY_ID:
        raise ValueError('Unknown news publisher')
    if values.get('category') and len(values['category']) > 80:
        raise ValueError('Invalid news category')
    if values.get('sort','newest') not in news_archive.SORTS:
        raise ValueError('Invalid news ordering')
    values['sort']=values.get('sort','newest')
    return values


def admin_request_authorized(handler):
    token=os.getenv('TC_ADMIN_TOKEN','').strip()
    if not token:
        handler.send_json({'error':'Administrative incident operations are disabled; configure TC_ADMIN_TOKEN'},503)
        return False
    if not admin_authorized(handler.headers.get('Authorization'),token):
        handler.send_json({'error':'Administrative authorization required'},401)
        return False
    return True


class Handler(SimpleHTTPRequestHandler):
    sync_stop=threading.Event()
    directory_root=WEB
    spa=False
    rate_lock=threading.Lock()
    research_slots=threading.BoundedSemaphore(4)
    # The server listens exclusively on loopback. One shared budget bounds queued lookups.
    calls={k:deque() for k in ('read','lookup','sync','ai','research')}
    limits={'read':240,'lookup':15,'sync':2,'ai':30,'research':60}

    def __init__(self,*args,**kwargs):
        super().__init__(*args,directory=str(self.directory_root),**kwargs)

    def parse_request(self):
        if len(self.raw_requestline)>MAX_REQUEST_LINE:
            self.close_connection=True
            self.requestline='<request line too long>'
            self.request_version='HTTP/1.1'
            self.command='GET'
            self.send_error(414,'Request line too long')
            return False
        return super().parse_request()

    def send_json(self,data,status=200):
        body=json.dumps(data,ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header('Content-Type','application/json; charset=utf-8')
        self.send_header('Cache-Control','no-store')
        self.send_header('Content-Length',str(len(body)))
        if status==429: self.send_header('Retry-After','60')
        self.end_headers()
        try: self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError): pass

    def end_headers(self):
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Referrer-Policy','no-referrer')
        script="'self' 'wasm-unsafe-eval'" if self.spa else "'self'"
        style="'self' 'unsafe-inline'" if self.spa else "'self'"
        connect="'self' blob: data:" if self.spa else "'self' blob:"
        self.send_header('Content-Security-Policy',f"default-src 'self'; script-src {script}; style-src {style}; img-src 'self' data: blob:; font-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; connect-src {connect}; worker-src 'self' blob:")
        super().end_headers()

    def list_directory(self,path):
        self.send_error(404)
        return None

    def allowed(self,kind):
        port=self.server.server_port
        hosts={f'{name}:{port}' for name in ('127.0.0.1','localhost')}
        if port==80: hosts.update(('127.0.0.1','localhost'))
        if self.headers.get('Host','').lower() not in hosts or not ipaddress.ip_address(self.client_address[0]).is_loopback:
            self.send_json({'error':'Local access required'},403)
            return False
        with self.rate_lock:
            calls=self.calls[kind]
            now=time.monotonic()
            while calls and calls[0]<=now-60: calls.popleft()
            if len(calls)<self.limits[kind]:
                calls.append(now)
                return True
        self.send_json({'error':'Request limit reached. Retry in one minute.'},429)
        return False

    def do_GET(self):
        u=urlsplit(self.path)
        if not u.path.startswith('/api/'):
            if self.spa and (u.path in ('/','/home','/overview','/explorer','/vulnerabilities','/library','/saved-articles',
                '/methodology','/about','/sources','/chronicle','/cyberattacks','/news','/categories','/incidents',
                '/ai','/threat-dna','/time-machine','/studio')
                or re.fullmatch(r'/(?:cve|incidents)/[^/]+',u.path)):
                self.path='/index.html'
            return super().do_GET()
        if not self.allowed('read'): return
        if len(self.path)>2048: return self.send_json({'error':'URL too long'},414)
        try:
            if u.path=='/api/overview' and not u.query: return self.send_json(intel.overview())
            if u.path=='/api/ai/status' and not u.query: return self.send_json(ai_engine.status())
            if u.path in ('/api/entities','/api/relationships','/api/history','/api/history/milestones'):
                if not self.allowed('research'): return
                read={'/api/entities':research_archive.entity_search,
                      '/api/relationships':research_archive.relationships,'/api/history/milestones':research_archive.milestones,
                      '/api/history':research_archive.vulnerability_history}[u.path]
                if not self.research_slots.acquire(blocking=False):
                    return self.send_json({'error':'Archive research is busy. Try again shortly.'},429)
                try: result=read(u.query)
                except ValueError: return self.send_json({'error':'Invalid research filters.'},400)
                finally: self.research_slots.release()
                return self.send_json(result if result is not None else {'error':'Entity not indexed.'},
                                      200 if result is not None else 404)
            if u.path.startswith('/api/archive/cves/'):
                identifier=u.path.removeprefix('/api/archive/cves/')
                if u.query or not intel.CVE_RE.fullmatch(identifier):
                    return self.send_json({'error':'Invalid CVE ID'},400)
                result=intel.local_detail(identifier)
                return self.send_json(result if result else {'error':'CVE not indexed.'},200 if result else 404)
            if u.path=='/api/categories' and not u.query:
                with intel.connect() as connection:
                    connection.execute('BEGIN')
                    return self.send_json({
                        'vulnerabilities':categorization.vulnerability_category_counts(connection),
                        'incidents':categorization.incident_category_counts(connection),
                    })
            if u.path=='/api/news/coverage' and not u.query: return self.send_json(news_archive.news_coverage())
            if u.path=='/api/news':
                try: params=news_filters(u.query)
                except ValueError: return self.send_json({'error':'Invalid news search or filter values.'},400)
                return self.send_json(news_archive.list_news(**params))
            if u.path=='/api/cves':
                try: params=filters(u.query)
                except ValueError: return self.send_json({'error':'Invalid search filters. Check dates, page and filter values.'},400)
                return self.send_json(intel.list_records(**params))
            if u.path.startswith('/api/cves/'):
                id=u.path.removeprefix('/api/cves/').upper()
                if u.query or not intel.CVE_RE.fullmatch(id): return self.send_json({'error':'Invalid CVE ID'},400)
                if not self.allowed('lookup'): return
                record=intel.lookup(id)
                return self.send_json(record if record else {'error':'CVE not found in NVD'},200 if record else 404)
            if u.path=='/api/incidents/coverage' and not u.query:
                return self.send_json(incidents.incident_coverage())
            if u.path=='/api/incidents':
                try: params=incident_filters(u.query)
                except ValueError: return self.send_json({'error':'Invalid incident filters or pagination.'},400)
                return self.send_json(incidents.incident_list(**params))
            if u.path.startswith('/api/incidents/'):
                suffix=u.path.removeprefix('/api/incidents/').split('/')
                if len(suffix)==2 and suffix[1] in ('timeline','evidence','related-cves') and not u.query:
                    slug=suffix[0]
                    if not incidents.SLUG_RE.fullmatch(slug):
                        return self.send_json({'error':'Invalid incident slug'},400)
                    result={
                        'timeline':incidents.incident_timeline,
                        'evidence':incidents.incident_evidence,
                        'related-cves':incidents.incident_related_cves
                    }[suffix[1]](slug)
                    return self.send_json(result if result is not None else {'error':'Incident not found'},200 if result is not None else 404)
                if len(suffix)==1 and not u.query:
                    if not incidents.SLUG_RE.fullmatch(suffix[0]):
                        return self.send_json({'error':'Invalid incident slug'},400)
                    item=incidents.incident_detail(suffix[0])
                    return self.send_json(item if item else {'error':'Incident not found'},200 if item else 404)
                return self.send_json({'error':'Unknown incident endpoint'},404)
            return self.send_json({'error':'Unknown endpoint'},404)
        except Exception as exc:
            return self.send_json({'error':intel.source_error(exc)},503)

    def do_POST(self):
        path=urlsplit(self.path)
        if path.path not in ('/api/sync','/api/ai/research','/api/ai/conversation','/api/admin/incidents/seed','/api/admin/incidents/draft',
            '/api/admin/incidents/publish','/api/admin/incidents/discover'):
            return self.send_json({'error':'Unknown endpoint'},404)
        host=self.headers.get('Host','')
        content_lengths=self.headers.get_all('Content-Length',[])
        draft_body=path.path=='/api/admin/incidents/draft'
        turn=path.path=='/api/ai/conversation'
        ai_body=turn or path.path=='/api/ai/research'
        if (self.headers.get('Origin') not in (None,'http://'+host)
            or self.headers.get('Sec-Fetch-Site')=='cross-site'
            or len(content_lengths)>1
            or (not draft_body and not ai_body and content_lengths not in ([],['0']))
            or (draft_body and (len(content_lengths)!=1 or not re.fullmatch(r'[0-9]{1,6}',content_lengths[0])))
            or (ai_body and (len(content_lengths)!=1 or not re.fullmatch(r'[0-9]{1,4}',content_lengths[0])))
            or self.headers.get('Transfer-Encoding')):
            self.close_connection=True
            return self.send_json({'error':'Forbidden'},403)
        if ai_body:
            if path.query: return self.send_json({'error':'AI endpoints do not accept a query string.'},400)
            if not self.allowed('ai'): return
            length=int(content_lengths[0])
            if not 1<=length<=(8192 if turn else 2048) or self.headers.get_content_type()!='application/json':
                return self.send_json({'error':'Use a bounded JSON research body.'},400)
            try:
                prior_timeout=self.connection.gettimeout()
                self.connection.settimeout(5)
                try: payload=json.loads(self.rfile.read(length))
                finally: self.connection.settimeout(prior_timeout)
                fields={'record_type','record_id'} | ({'question','prior_turns'} if turn else {'task'})
                if not isinstance(payload,dict) or set(payload)!=fields:
                    return self.send_json({'error':'Invalid research fields.'},400)
                client_key=hashlib.sha256(self.client_address[0].encode()).hexdigest()
                if turn:
                    return self.send_json(ai_engine.research_turn(
                        payload['record_type'],payload['record_id'],payload['question'],payload['prior_turns'],client_key))
                return self.send_json(ai_engine.research(
                    payload['record_type'],payload['record_id'],payload['task'],client_key,
                ))
            except TimeoutError:
                self.close_connection=True
                return self.send_json({'error':'Request body timed out.'},408)
            except ValueError:
                return self.send_json({'error':'Invalid research JSON.'},400)
            except ai_engine.ResearchError as exc:
                status=404 if exc.code=='record_not_found' else 400
                if turn:
                    if exc.code in ('client_rate_limited','local_daily_budget_exhausted','provider_quota_exhausted'):
                        status=429
                    elif exc.code not in ('invalid_question','invalid_request','invalid_record_id','record_not_found'):
                        status=503
                return self.send_json({'error':exc.code},status)
            except Exception as exc:
                return self.send_json({'error':intel.source_error(exc)},503)
        if not self.allowed('sync'): return
        if not admin_request_authorized(self): return
        if path.path=='/api/sync':
            if path.query: return self.send_json({'error':'Synchronization endpoint does not accept a query string'},400)
            if os.getenv('TC_OFFLINE')=='1': return self.send_json({'error':'Offline mode is enabled'},503)
            status=start_sync(self.sync_stop)
            return self.send_json({'status':status},202) if status else self.send_json({'error':'Synchronization unavailable'},503)
        if path.path=='/api/admin/incidents/seed':
            if content_lengths not in ([],['0']) or path.query:
                return self.send_json({'error':'Seed operation does not accept a body or query string'},400)
            return self.send_json({'results':incidents.seed_reviewed_catalog()},200)
        if path.path=='/api/admin/incidents/publish':
            params=parse_qs(path.query,keep_blank_values=True,max_num_fields=1)
            if content_lengths not in ([],['0']) or set(params)!={'slug'} or len(params['slug'])!=1:
                return self.send_json({'error':'Provide exactly one incident slug query parameter'},400)
            slug=params['slug'][0]
            if not incidents.SLUG_RE.fullmatch(slug):
                return self.send_json({'error':'Invalid incident slug'},400)
            result=incidents.publish_incident(slug)
            return self.send_json(result if result else {'error':'Incident draft not found'},200 if result else 404)
        if path.path=='/api/admin/incidents/draft':
            if path.query or len(content_lengths)!=1 or not re.fullmatch(r'[0-9]{1,6}',content_lengths[0]):
                return self.send_json({'error':'Draft operation requires one bounded JSON request body'},400)
            length=int(content_lengths[0])
            if not 1<=length<=250000 or self.headers.get_content_type()!='application/json':
                return self.send_json({'error':'Draft body must be JSON and smaller than 250 KB'},400)
            try:
                payload=json.loads(self.rfile.read(length))
                result=incidents.save_draft(payload)
                return self.send_json(result,200)
            except (ValueError,UnicodeDecodeError,json.JSONDecodeError) as exc:
                return self.send_json({'error':str(exc)},400)
            except Exception as exc:
                return self.send_json({'error':intel.source_error(exc)},503)
        if content_lengths not in ([],['0']) or path.query:
            return self.send_json({'error':'Discovery operation does not accept a body or query string'},400)
        if os.getenv('TC_OFFLINE')=='1':
            return self.send_json({'error':'Offline mode is enabled'},503)
        try:
            result=incident_providers.discover()
            return self.send_json(result,200)
        except Exception as exc:
            return self.send_json({'error':intel.source_error(exc)},503)


def start_sync(stop):
    ready=queue.Queue()

    def worker():
        started=False

        def acquired():
            nonlocal started
            started=True
            ready.put('started')

        try:
            sync_manager.run_jobs(sync_manager.VULNERABILITY_JOBS,stop=stop,acquired=acquired)
        except intel.SyncBusy:
            ready.put('already running')
        except KeyboardInterrupt:
            if not started:
                ready.put(None)
        except Exception as exc:
            if not started:
                ready.put(None)
            sync_manager.emit({'event':'run_failed','detail':intel.source_error(exc)})

    threading.Thread(target=worker).start()
    return ready.get()


def scheduled(stop):
    while not stop.is_set():
        try:
            sync_manager.run_jobs(sync_manager.VULNERABILITY_JOBS,due=True,stop=stop)
        except intel.SyncBusy:
            pass
        except KeyboardInterrupt:
            return
        except Exception as exc:
            sync_manager.emit({'event':'run_failed','detail':intel.source_error(exc)})
        stop.wait(60)


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--port',type=int,default=8000)
    p.add_argument('--no-sync',action='store_true')
    p.add_argument('--app',action='store_true',help='Explicitly serve the built React application (default)')
    p.add_argument('--legacy',action='store_true',help='Serve the legacy static interface for recovery')
    a=p.parse_args()
    if not 1<=a.port<=65535: p.error('port must be between 1 and 65535')
    if a.app and a.legacy: p.error('--app and --legacy cannot be used together')
    try: validate_server_configuration()
    except ValueError as exc: p.error(str(exc))
    if a.app or not a.legacy:
        Handler.directory_root=ROOT/'apps/web/dist'
        Handler.spa=True
        if not (Handler.directory_root/'index.html').is_file(): p.error('Run the frontend build first')
    else:
        Handler.directory_root=WEB
        Handler.spa=False
    with intel.connect(): pass
    with ThreadingHTTPServer(('127.0.0.1',a.port),Handler) as server:
        Handler.sync_stop=threading.Event()
        if not a.no_sync and os.getenv('TC_OFFLINE')!='1': threading.Thread(target=scheduled,args=(Handler.sync_stop,)).start()
        print(f'ThreatChronicle · http://127.0.0.1:{a.port}',flush=True)
        try: server.serve_forever()
        except KeyboardInterrupt: pass
        finally: Handler.sync_stop.set()


if __name__=='__main__':
    main()
