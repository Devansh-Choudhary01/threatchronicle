"""ThreatChronicle local intelligence engine. No third-party dependencies."""
import json, os, re, sqlite3, tempfile, threading, time
from datetime import datetime, timezone, timedelta
from email.utils import parsedate_to_datetime
from functools import wraps
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
from sync_runtime import LOCK, RequestDeadline, SyncBusy, check_stop, guard, wait

ROOT = Path(__file__).resolve().parent
DB = Path(os.environ.get('TC_DB', ROOT / 'data' / 'intelligence.sqlite3'))
NVD = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
KEV = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
KEV_MIRROR = 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json'
EPSS = 'https://api.first.org/data/v1/epss'
CVE_RE = re.compile(r'^CVE-[0-9]{4}-[0-9]{4,24}$')
NVD_LOCK = threading.Lock()
SCHEMA_LOCK = threading.Lock()
SCHEMA_VERSION = 7

def now(): return datetime.now(timezone.utc).isoformat(timespec='seconds')

def sync_guard(stop=None):
    validate_runtime_configuration()
    return guard(DB,stop)

def exclusive_sync(function):
    @wraps(function)
    def locked(*args,**kwargs):
        with sync_guard():
            return function(*args,**kwargs)
    return locked
class ClosingConnection(sqlite3.Connection):
    def __exit__(self, *args):
        try: return super().__exit__(*args)
        finally: self.close()

def _within(path, root):
    try:
        Path(path).resolve().relative_to(Path(root).resolve())
        return True
    except ValueError:
        return False

def _test_scoped_path(path):
    markers=re.compile(r'(^|[-_.])(test|tests|fixture|fixtures|tmp|temp|temporary)([-_.]|$)',re.I)
    return any(markers.search(part) for part in Path(path).parts)

def validate_runtime_configuration():
    environment=os.getenv('TC_ENV','development').strip().lower()
    if environment not in ('development','test','production'):
        raise ValueError('TC_ENV must be development, test, or production')
    offline=os.getenv('TC_OFFLINE','')
    if offline not in ('','0','1'):
        raise ValueError('TC_OFFLINE must be 0 or 1')
    raw_db=os.getenv('TC_DB','').strip()
    if raw_db and Path(raw_db).expanduser().resolve()!=DB.resolve():
        raise ValueError('TC_DB must be set before the application starts')
    database=DB.resolve()
    temporary=Path(tempfile.gettempdir()).resolve()
    project=ROOT.resolve()
    if environment=='test':
        if not raw_db or not _within(database,temporary) or _within(database,project):
            raise ValueError('TC_ENV=test requires TC_DB to point to an isolated temporary database')
        raw_backup=os.getenv('TC_BACKUP_DIR','').strip()
        if raw_backup and not _within(Path(raw_backup).expanduser(),temporary):
            raise ValueError('Test backups must be stored under the temporary directory')
    if environment=='production':
        if not raw_db or not Path(raw_db).expanduser().is_absolute():
            raise ValueError('TC_ENV=production requires an absolute TC_DB outside the repository')
        if _within(database,project) or _within(database,temporary) or _test_scoped_path(database):
            raise ValueError('Production cannot use a repository, test, fixture, or temporary database path')
        raw_backup=os.getenv('TC_BACKUP_DIR','').strip()
        if not raw_backup or not Path(raw_backup).expanduser().is_absolute():
            raise ValueError('TC_ENV=production requires an absolute TC_BACKUP_DIR')
        backup_directory=Path(raw_backup).expanduser().resolve()
        if _within(backup_directory,project) or _within(backup_directory,temporary) or _test_scoped_path(backup_directory):
            raise ValueError('Production backups must be stored outside the repository and temporary directories')
    return environment

def _table_counts(connection):
    names=[row[0] for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
    counts={}
    for name in names:
        quoted='"'+name.replace('"','""')+'"'
        counts[name]=connection.execute('SELECT COUNT(*) FROM '+quoted).fetchone()[0]
    return counts

def _copy_database(source_path,destination_path):
    reader=sqlite3.connect(Path(source_path).resolve().as_uri()+'?mode=ro',uri=True,timeout=30)
    destination=sqlite3.connect(destination_path,timeout=30)
    try:
        reader.backup(destination)
        destination.commit()
    finally:
        reader.close()
        destination.close()

def verify_migration_backup(path,source_version,source_counts):
    path=Path(path)
    if not path.is_file() or path.stat().st_size==0:
        raise RuntimeError('SQLite migration backup is missing or empty')
    backup=sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=30)
    try:
        quick=backup.execute('PRAGMA quick_check').fetchall()
        integrity=backup.execute('PRAGMA integrity_check').fetchall()
        version=backup.execute('PRAGMA user_version').fetchone()[0]
        counts=_table_counts(backup)
    finally:
        backup.close()
    if quick!=[('ok',)] or integrity!=[('ok',)]:
        raise RuntimeError('SQLite migration backup failed its integrity checks')
    if version!=source_version or counts!=source_counts:
        raise RuntimeError('SQLite migration backup does not match the source schema and record counts')
    return {'quick_check':'ok','integrity_check':'ok','schema_version':version,'table_counts':counts}

def create_verified_migration_backup(connection,source_version):
    configured=os.getenv('TC_BACKUP_DIR','').strip()
    directory=Path(configured).expanduser() if configured else DB.parent/'backups'
    directory.mkdir(parents=True,exist_ok=True)
    counts=_table_counts(connection)
    stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    path=directory/(f'{DB.stem}-pre-migration-v{source_version}-to-v{SCHEMA_VERSION}-{stamp}.sqlite3')
    _copy_database(DB,path)
    verified=verify_migration_backup(path,source_version,counts)
    return {
        'database':str(DB.resolve()),
        'backup_path':str(path.resolve()),
        'from_version':source_version,
        'to_version':SCHEMA_VERSION,
        'pre_migration_table_counts':counts,
        'backup_verification':verified
    }

def record_migration_result(backup_info,status,error=None):
    if not backup_info:
        return
    path=Path(backup_info['backup_path']+'.migration.json')
    temporary=Path(str(path)+'.tmp')
    result={
        **backup_info,
        'status':status,
        'recorded_at':now()
    }
    if error is not None:
        result['error']=f'{type(error).__name__}: {str(error)[:240]}'
    with temporary.open('w',encoding='utf-8') as stream:
        json.dump(result,stream,ensure_ascii=False,sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary,path)

def connect():
    validate_runtime_configuration()
    existing=DB.is_file()
    DB.parent.mkdir(parents=True, exist_ok=True)
    c=sqlite3.connect(DB, timeout=30, factory=ClosingConnection); c.row_factory=sqlite3.Row
    try:
        c.execute('PRAGMA busy_timeout=30000')
        c.execute('PRAGMA foreign_keys=ON')
        version=c.execute('PRAGMA user_version').fetchone()[0]
        if version>SCHEMA_VERSION:
            raise RuntimeError(f'Database schema {version} is newer than supported schema {SCHEMA_VERSION}')
        if version<SCHEMA_VERSION:
            with SCHEMA_LOCK:
                migrate(c,existing=existing)
        c.execute('PRAGMA journal_mode=WAL')
        return c
    except BaseException:
        c.close()
        raise

def migrate(c,*,existing=True):
    # SQLite serializes first-open migrations across CLI and HTTP processes.
    c.execute('BEGIN IMMEDIATE')
    backup_info=None
    try:
        source_version=c.execute('PRAGMA user_version').fetchone()[0]
        if source_version>=SCHEMA_VERSION:
            c.commit()
            return False
        if source_version>SCHEMA_VERSION:
            raise RuntimeError(f'Database schema {source_version} is newer than supported schema {SCHEMA_VERSION}')
        if existing:
            backup_info=create_verified_migration_backup(c,source_version)
            record_migration_result(backup_info,'prepared')
        schema = '''CREATE TABLE IF NOT EXISTS cves(id TEXT PRIMARY KEY, published TEXT, modified TEXT, score REAL, severity TEXT, description TEXT, payload TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS cves_published ON cves(published DESC);
    CREATE TABLE IF NOT EXISTS kev(id TEXT PRIMARY KEY, payload TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS epss(id TEXT PRIMARY KEY, payload TEXT NOT NULL, fetched TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS sources(name TEXT PRIMARY KEY, last_attempt TEXT, last_success TEXT, status TEXT, detail TEXT, cursor TEXT);
    CREATE INDEX IF NOT EXISTS cves_severity ON cves(severity,published DESC);
    CREATE INDEX IF NOT EXISTS cves_modified ON cves(modified DESC,id);
    CREATE INDEX IF NOT EXISTS cves_score ON cves(score DESC,id);
    CREATE TABLE IF NOT EXISTS cve_products(id TEXT, vendor TEXT, product TEXT, PRIMARY KEY(id,vendor,product));
    CREATE INDEX IF NOT EXISTS products_vendor ON cve_products(vendor,product,id);
    CREATE INDEX IF NOT EXISTS products_product ON cve_products(product,id);
    CREATE TABLE IF NOT EXISTS cve_cwes(id TEXT, cwe TEXT, PRIMARY KEY(id,cwe));
    CREATE INDEX IF NOT EXISTS cwes_value ON cve_cwes(cwe,id);
    CREATE TABLE IF NOT EXISTS processed(name TEXT PRIMARY KEY, count INTEGER);
    CREATE TABLE IF NOT EXISTS imports(start TEXT,end TEXT,window TEXT,offset INTEGER,processed INTEGER,completed INTEGER,updated TEXT,status TEXT NOT NULL DEFAULT 'pending',attempts INTEGER NOT NULL DEFAULT 0,last_error TEXT,last_attempt TEXT,last_success TEXT,PRIMARY KEY(start,end));
    CREATE TABLE IF NOT EXISTS import_runs(id INTEGER PRIMARY KEY AUTOINCREMENT,start TEXT NOT NULL,end TEXT NOT NULL,started TEXT NOT NULL,finished TEXT,status TEXT NOT NULL,records INTEGER NOT NULL DEFAULT 0,error TEXT);
    CREATE INDEX IF NOT EXISTS import_runs_range ON import_runs(start,end,started DESC);
    CREATE TABLE IF NOT EXISTS source_attempts(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,attempted TEXT NOT NULL,status TEXT NOT NULL,detail TEXT,processed INTEGER);
    CREATE INDEX IF NOT EXISTS source_attempts_recent ON source_attempts(name,attempted DESC);
    CREATE TABLE IF NOT EXISTS pacing(provider TEXT PRIMARY KEY, last_call REAL);
    CREATE TABLE IF NOT EXISTS epss_checks(id TEXT PRIMARY KEY, checked TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS incidents(
        id TEXT PRIMARY KEY,
        slug TEXT NOT NULL UNIQUE,
        title TEXT NOT NULL,
        category TEXT NOT NULL,
        occurrence_start TEXT,
        occurrence_end TEXT,
        date_precision TEXT NOT NULL CHECK(date_precision IN ('day','month','year','range','unknown')),
        disclosed_on TEXT,
        editorial_summary TEXT NOT NULL,
        narrative TEXT NOT NULL,
        verification_status TEXT NOT NULL CHECK(verification_status IN ('reviewed','mixed','contested')),
        status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','published')),
        published_at TEXT,
        revision INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS incidents_publication ON incidents(status,occurrence_start DESC,slug);
    CREATE TABLE IF NOT EXISTS incident_aliases(
        incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        alias TEXT NOT NULL COLLATE NOCASE UNIQUE,
        PRIMARY KEY(incident_id,alias)
    );
    CREATE TABLE IF NOT EXISTS incident_evidence(
        id TEXT PRIMARY KEY,
        incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        source_organization TEXT NOT NULL,
        source_title TEXT NOT NULL,
        canonical_url TEXT NOT NULL,
        published_at TEXT,
        modified_at TEXT,
        retrieved_at TEXT NOT NULL,
        locator TEXT NOT NULL,
        excerpt TEXT,
        verification_status TEXT NOT NULL CHECK(verification_status IN ('verified','reported','disputed')),
        UNIQUE(incident_id,canonical_url)
    );
    CREATE INDEX IF NOT EXISTS incident_evidence_case ON incident_evidence(incident_id,id);
    CREATE TABLE IF NOT EXISTS incident_claims(
        id TEXT PRIMARY KEY,
        incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        kind TEXT NOT NULL,
        claim_text TEXT NOT NULL,
        verification_status TEXT NOT NULL CHECK(verification_status IN ('confirmed','reported','disputed','unknown','editorial')),
        numeric_value TEXT,
        currency TEXT,
        value_date TEXT,
        CHECK((numeric_value IS NULL AND currency IS NULL AND value_date IS NULL)
           OR (numeric_value IS NOT NULL AND currency IS NOT NULL AND value_date IS NOT NULL))
    );
    CREATE INDEX IF NOT EXISTS incident_claims_case ON incident_claims(incident_id,kind,id);
    CREATE TABLE IF NOT EXISTS incident_claim_evidence(
        claim_id TEXT NOT NULL REFERENCES incident_claims(id) ON DELETE CASCADE,
        evidence_id TEXT NOT NULL REFERENCES incident_evidence(id) ON DELETE CASCADE,
        PRIMARY KEY(claim_id,evidence_id)
    );
    CREATE TABLE IF NOT EXISTS incident_timeline_events(
        id TEXT PRIMARY KEY,
        incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        occurred_on TEXT NOT NULL,
        ended_on TEXT,
        date_precision TEXT NOT NULL CHECK(date_precision IN ('day','month','year','range')),
        event_type TEXT NOT NULL,
        title TEXT NOT NULL,
        narrative TEXT NOT NULL,
        verification_status TEXT NOT NULL CHECK(verification_status IN ('confirmed','reported','disputed','editorial')),
        position INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS incident_timeline_order ON incident_timeline_events(incident_id,occurred_on,position,id);
    CREATE TABLE IF NOT EXISTS incident_event_evidence(
        event_id TEXT NOT NULL REFERENCES incident_timeline_events(id) ON DELETE CASCADE,
        evidence_id TEXT NOT NULL REFERENCES incident_evidence(id) ON DELETE CASCADE,
        PRIMARY KEY(event_id,evidence_id)
    );
    CREATE TABLE IF NOT EXISTS incident_related_cves(
        incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        cve_id TEXT NOT NULL,
        claim_id TEXT NOT NULL REFERENCES incident_claims(id) ON DELETE CASCADE,
        PRIMARY KEY(incident_id,cve_id)
    );
    CREATE TABLE IF NOT EXISTS incident_techniques(
        incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        technique_id TEXT NOT NULL,
        name TEXT NOT NULL,
        relationship TEXT NOT NULL,
        claim_id TEXT NOT NULL REFERENCES incident_claims(id) ON DELETE CASCADE,
        PRIMARY KEY(incident_id,technique_id)
    );
    CREATE TABLE IF NOT EXISTS incident_revisions(
        incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        revision INTEGER NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('draft','published')),
        snapshot_json TEXT NOT NULL,
        note TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY(incident_id,revision)
    );
    CREATE TABLE IF NOT EXISTS incident_candidates(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        provider TEXT NOT NULL,
        source_url TEXT NOT NULL,
        source_title TEXT NOT NULL,
        published_at TEXT,
        discovered_at TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'unreviewed' CHECK(status IN ('unreviewed','reviewed','dismissed')),
        review_note TEXT,
        UNIQUE(provider,source_url)
    );
    CREATE INDEX IF NOT EXISTS incident_candidates_review ON incident_candidates(status,discovered_at DESC);
    CREATE TABLE IF NOT EXISTS incident_provider_runs(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        provider TEXT NOT NULL,
        started_at TEXT NOT NULL,
        completed_at TEXT,
        status TEXT NOT NULL CHECK(status IN ('running','ok','failed')),
        discovered INTEGER NOT NULL DEFAULT 0,
        detail TEXT
    );
    CREATE TABLE IF NOT EXISTS ai_responses(
        cache_key TEXT PRIMARY KEY,
        record_type TEXT NOT NULL CHECK(record_type IN ('cve','incident')),
        record_id TEXT NOT NULL,
        task TEXT NOT NULL,
        source_revision TEXT NOT NULL,
        model TEXT NOT NULL,
        prompt_version TEXT NOT NULL,
        schema_version INTEGER NOT NULL,
        response_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS ai_responses_record ON ai_responses(record_type,record_id,task);
    CREATE TABLE IF NOT EXISTS ai_usage(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        occurred_at TEXT NOT NULL,
        provider TEXT NOT NULL,
        model TEXT NOT NULL,
        record_type TEXT NOT NULL,
        task TEXT NOT NULL,
        status TEXT NOT NULL,
        error_code TEXT,
        input_tokens INTEGER,
        output_tokens INTEGER,
        source_revision TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS ai_usage_day ON ai_usage(provider,occurred_at,status);
    CREATE TABLE IF NOT EXISTS news_sources(
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        endpoint TEXT NOT NULL,
        feed_format TEXT NOT NULL CHECK(feed_format IN ('rss','atom','html')),
        attribution TEXT NOT NULL,
        terms_url TEXT,
        access_note TEXT NOT NULL,
        enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
        status TEXT NOT NULL DEFAULT 'pending',
        last_attempt TEXT,
        last_success TEXT,
        detail TEXT,
        etag TEXT,
        last_modified TEXT,
        item_count INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS news_sources_status ON news_sources(enabled,status);
    CREATE TABLE IF NOT EXISTS news_items(
        id TEXT PRIMARY KEY,
        canonical_url TEXT NOT NULL UNIQUE,
        source_id TEXT NOT NULL REFERENCES news_sources(id) ON DELETE RESTRICT,
        title TEXT NOT NULL CHECK(length(title) BETWEEN 1 AND 500),
        published_at TEXT,
        source_updated_at TEXT,
        retrieved_at TEXT NOT NULL,
        revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>0),
        content_hash TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS news_items_published ON news_items(published_at DESC,id);
    CREATE INDEX IF NOT EXISTS news_items_source ON news_items(source_id,published_at DESC);
    CREATE TABLE IF NOT EXISTS news_item_categories(
        item_id TEXT NOT NULL REFERENCES news_items(id) ON DELETE CASCADE,
        category TEXT NOT NULL,
        PRIMARY KEY(item_id,category)
    );
    CREATE INDEX IF NOT EXISTS news_categories_value ON news_item_categories(category,item_id);
    CREATE TABLE IF NOT EXISTS news_media(
        item_id TEXT PRIMARY KEY REFERENCES news_items(id) ON DELETE CASCADE,
        image_url TEXT CHECK(image_url IS NULL OR (length(image_url)<=2048 AND image_url LIKE 'https://%')),
        origin TEXT NOT NULL CHECK(origin IN ('feed','page','none')),
        checked_at TEXT NOT NULL
    );
    '''
        for statement in schema.split(';'):
            if statement.strip():
                c.execute(statement)
        import_columns={row['name'] for row in c.execute('PRAGMA table_info(imports)')}
        for name,definition in (
            ('status',"TEXT NOT NULL DEFAULT 'pending'"),
            ('attempts','INTEGER NOT NULL DEFAULT 0'),
            ('last_error','TEXT'),
            ('last_attempt','TEXT'),
            ('last_success','TEXT')
        ):
            if name not in import_columns:
                c.execute(f'ALTER TABLE imports ADD COLUMN {name} {definition}')
        c.execute('''UPDATE imports SET status='complete',last_success=updated
            WHERE completed=1 AND status='pending' ''')
        for row in c.execute('SELECT payload FROM cves'):
            index_facets(c,json.loads(row[0]))
        c.execute(f'PRAGMA user_version={SCHEMA_VERSION}')
        c.commit()
    except BaseException as exc:
        c.rollback()
        if backup_info:
            record_migration_result(backup_info,'failed',exc)
        raise
    if backup_info:
        record_migration_result(backup_info,'completed')
    return True

def index_facets(c, record):
    products = []
    for criterion in record.get('affected_cpes', []):
        parts = re.split(r'(?<!\\):', criterion)
        if len(parts) >= 5 and parts[:2] == ['cpe','2.3']:
            products.append((record['id'],parts[3].lower(),parts[4].lower()))
    c.executemany('INSERT OR IGNORE INTO cve_products VALUES(?,?,?)', products)
    c.executemany('INSERT OR IGNORE INTO cve_cwes VALUES(?,?)',
                  [(record['id'],w.upper()) for w in record.get('weaknesses',[])])

def get_json(url, headers=None):
    request=Request(url, headers={'User-Agent':'ThreatChronicle/0.1 (educational vulnerability intelligence)', 'Accept':'application/json'})
    for name,value in (headers or {}).items():
        request.add_unredirected_header(name,value)
    with urlopen(request, timeout=25) as r:
        return json.load(r)

class RetryDeferred(OSError):
    """The provider's Retry-After window has not expired."""


def retry_request(request, *, provider, attempts=4, base_delay=1, max_delay=300):
    key='retry:'+provider
    with connect() as db:
        cooldown=db.execute('SELECT last_call FROM pacing WHERE provider=?',(key,)).fetchone()
    if cooldown and cooldown[0]>time.time():
        raise RetryDeferred()
    waiting=False
    for attempt in range(attempts):
        check_stop()
        try:
            result=request()
            if waiting:
                with connect() as db:
                    db.execute('DELETE FROM pacing WHERE provider=?',(key,))
            return result
        except (HTTPError,URLError,ConnectionError,TimeoutError) as exc:
            if isinstance(exc, RequestDeadline):
                raise
            hint=0
            if isinstance(exc,HTTPError):
                if exc.code not in (429,500,502,503,504):
                    raise
                header=(exc.headers or {}).get('Retry-After','').strip()
                try:
                    if header:
                        hint=int(header) if header.isascii() and header.isdigit() else parsedate_to_datetime(header).timestamp()-time.time()
                        hint=max(0,min(hint,253402300799-time.time()))
                except (ValueError,TypeError,OverflowError):
                    pass
            delay=max(base_delay*2**attempt,hint)
            if hint:
                # Persist the wait before sleeping so a restart cannot discard it.
                with connect() as db:
                    db.execute('INSERT OR REPLACE INTO pacing VALUES(?,?)',(key,time.time()+hint))
                waiting=True
            if attempt+1==attempts or delay>max_delay:
                raise
            wait(delay)


def get_json_retry(url, headers=None, attempts=4, base_delay=1):
    return retry_request(lambda:get_json(url,headers),provider=urlsplit(url).hostname,
                         attempts=attempts,base_delay=base_delay)

def nvd(params):
    key=os.getenv('NVD_API_KEY','').strip()
    def fetch():
        with connect() as c:
            c.execute('BEGIN IMMEDIATE')
            row=c.execute("SELECT last_call FROM pacing WHERE provider='NVD'").fetchone()
            slot=max(time.time(), (row[0] if row else 0)+(0.7 if key else 6.2))
            c.execute("INSERT OR REPLACE INTO pacing VALUES('NVD',?)",(slot,))
        wait(max(0,slot-time.time()))
        # A None value is a bare flag such as NVD's documented `hasKev` parameter.
        query='&'.join(urlencode({name:value}) if value is not None else quote(name,safe='') for name,value in params.items())
        return get_json(NVD+'?'+query, {'apiKey':key} if key else {})
    with NVD_LOCK:
        return retry_request(fetch,provider='NVD',base_delay=6)

def valid_url(s):
    if not isinstance(s,str) or '\\' in s or any(ord(ch)<32 for ch in s): return False
    try:
        parts=urlsplit(s)
        return parts.scheme in ('https','http') and bool(parts.hostname) and parts.username is None and parts.password is None
    except ValueError: return False

def normalize(raw):
    r=raw.get('cve',raw); id=r.get('id','')
    if not CVE_RE.fullmatch(id): raise ValueError('Invalid CVE identifier')
    desc=next((d.get('value','') for d in r.get('descriptions',[]) if d.get('lang')=='en'),'')
    metrics=[]
    for name in ('cvssMetricV40','cvssMetricV31','cvssMetricV30','cvssMetricV2'):
        for item in r.get('metrics',{}).get(name,[]):
            d=item.get('cvssData',{}); score=d.get('baseScore')
            if not isinstance(score,(int,float)) or not 0<=score<=10: continue
            sev=d.get('baseSeverity') or item.get('baseSeverity')
            metrics.append({'version':d.get('version'),'score':score,'severity':sev,'vector':d.get('vectorString'),'source':item.get('source'),'type':item.get('type')})
    metrics.sort(key=lambda m: (str(m['version'] or ''),m['type']=='Primary'),reverse=True)
    primary=metrics[0] if metrics else {}; score=primary.get('score')
    severity=primary.get('severity') or ('CRITICAL' if score>=9 and primary.get('version')!='2.0' else 'HIGH' if score>=7 else 'MEDIUM' if score>=4 else 'LOW' if score>0 else 'NONE') if score is not None else 'UNSCORED'
    weaknesses=sorted({d.get('value') for w in r.get('weaknesses',[]) for d in w.get('description',[]) if d.get('lang')=='en' and d.get('value')})
    refs=[{'url':x['url'],'tags':x.get('tags',[]),'source':x.get('source')} for x in r.get('references',[]) if valid_url(x.get('url'))]
    products=set()
    ranges=[]
    def visit(node):
        for match in node.get('cpeMatch',[]):
            if match.get('vulnerable') and match.get('criteria'):
                products.add(match['criteria'])
                ranges.append({k:match[k] for k in ('criteria','versionStartIncluding','versionStartExcluding','versionEndIncluding','versionEndExcluding') if match.get(k)})
        for child in node.get('nodes',[])+node.get('children',[]): visit(child)
    for conf in r.get('configurations',[]): visit(conf)
    return {'id':id,'published':r.get('published'),'modified':r.get('lastModified'),'status':r.get('vulnStatus'),'description':desc,'score':score,'severity':severity.upper(),'metrics':metrics,'weaknesses':weaknesses,'references':refs,'affected_cpes':sorted(products),'affected_versions':ranges,'source_url':'https://nvd.nist.gov/vuln/detail/'+id}

def save_cves(c, records):
    for r in records:
        changed=c.execute('''INSERT INTO cves VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET published=excluded.published, modified=excluded.modified, score=excluded.score, severity=excluded.severity, description=excluded.description, payload=excluded.payload WHERE COALESCE(excluded.modified,'')>=COALESCE(cves.modified,'')''',(r['id'],r['published'],r['modified'],r['score'],r['severity'],r['description'],json.dumps(r,ensure_ascii=False)))
        if changed.rowcount:
            c.execute('DELETE FROM cve_products WHERE id=?',(r['id'],))
            c.execute('DELETE FROM cve_cwes WHERE id=?',(r['id'],))
            index_facets(c,r)

def state(name,status,detail,cursor=None,processed=None):
    with connect() as c:
        record_source(c,name,status,detail,cursor,processed)

def record_source(c,name,status,detail,cursor=None,processed=None):
    t=now(); c.execute('''INSERT INTO sources VALUES(?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET last_attempt=excluded.last_attempt,last_success=COALESCE(excluded.last_success,sources.last_success),status=excluded.status,detail=excluded.detail,cursor=COALESCE(excluded.cursor,sources.cursor)''',(name,t,t if status=='ok' else None,status,detail,cursor))
    c.execute('INSERT INTO source_attempts(name,attempted,status,detail,processed) VALUES(?,?,?,?,?)',
              (name,t,status,detail,processed))
    if processed is not None:
        c.execute('INSERT OR REPLACE INTO processed VALUES(?,?)',(name,processed))

@exclusive_sync
def sync_kev():
    try: data=get_json_retry(KEV); origin=KEV
    except (OSError,ValueError) as exc:
        if isinstance(exc,RetryDeferred) or isinstance(exc,HTTPError) and exc.code==429:
            raise
        data=get_json_retry(KEV_MIRROR); origin=KEV_MIRROR
    rows=data['vulnerabilities']
    if not isinstance(rows,list) or not rows or len(rows)!=data.get('count',len(rows)): raise ValueError('Incomplete KEV feed')
    if not all(CVE_RE.fullmatch(x.get('cveID','')) for x in rows): raise ValueError('Invalid KEV identifier')
    with connect() as c:
        c.execute('DELETE FROM kev'); c.executemany('INSERT INTO kev VALUES(?,?)',[(x['cveID'],json.dumps(x,ensure_ascii=False)) for x in rows])
        record_source(c,'CISA KEV','ok',f'{len(rows)} catalog entries · {origin}',processed=len(rows))
    return len(rows)

def nvd_page(data, offset):
    rows=data['vulnerabilities']
    total=data['totalResults']
    if (not isinstance(rows,list) or type(total) is not int or total<0
        or data.get('startIndex',offset)!=offset or (not rows and offset<total)
        or (rows and offset+len(rows)>total)):
        raise ValueError('Incomplete NVD page')
    return rows,total

@exclusive_sync
def sync_nvd(days=7, *, max_windows=None):
    with connect() as c: prior=c.execute("SELECT cursor FROM sources WHERE name='NVD'").fetchone()
    end=datetime.now(timezone.utc); start=end-timedelta(days=days)
    if prior and prior['cursor']: start=datetime.fromisoformat(prior['cursor'])-timedelta(minutes=5)
    if start>end: start=end-timedelta(days=days)
    count=windows=0
    # Commit completed windows and advance checkpoint only after a complete window.
    while start<end:
        check_stop()
        stop=min(end,start+timedelta(days=30)); mode='lastMod' if prior and prior['cursor'] else 'pub'
        params={mode+'StartDate':start.isoformat(timespec='milliseconds'),mode+'EndDate':stop.isoformat(timespec='milliseconds'),'resultsPerPage':1000}; offset=0
        while True:
            check_stop()
            rows,total=nvd_page(nvd({**params,'startIndex':offset}),offset)
            records=[normalize(x) for x in rows]
            with connect() as c: save_cves(c,records)
            count+=len(rows); offset+=len(rows)
            if offset>=total: break
        state('NVD','ok',f'{count} records processed in this run',stop.isoformat(),count); start=stop
        windows+=1
        if max_windows is not None and windows>=max_windows:
            break
    return count

@exclusive_sync
def sync_kev_details():
    """Full NVD records for every CVE that NVD marks as in CISA's KEV catalog (one or two pages)."""
    count=offset=0
    while True:
        check_stop()
        rows,total=nvd_page(nvd({'hasKev':None,'resultsPerPage':2000,'startIndex':offset}),offset)
        records=[normalize(x) for x in rows]
        with connect() as c: save_cves(c,records)
        count+=len(rows); offset+=len(rows)
        if offset>=total: break
    return count

EPSS_BATCH_SIZE=50

def save_epss_scores(c,scores,checked):
    c.executemany('''INSERT INTO epss VALUES(?,?,?) ON CONFLICT(id) DO UPDATE
        SET payload=excluded.payload,fetched=excluded.fetched
        WHERE COALESCE(json_extract(excluded.payload,'$.date'),'')>=
              COALESCE(json_extract(epss.payload,'$.date'),'')''',
        ((identifier,json.dumps(item),checked) for identifier,item in scores))

def save_epss_checks(c,ids,checked):
    c.executemany('''INSERT INTO epss_checks VALUES(?,?) ON CONFLICT(id)
        DO UPDATE SET checked=MAX(excluded.checked,epss_checks.checked)''',
        ((identifier,checked) for identifier in ids))

@exclusive_sync
def enrich_epss(ids,*,update_state=True):
    ids=list(dict.fromkeys(ids))
    if any(not CVE_RE.fullmatch(id) for id in ids):
        raise ValueError('Invalid CVE identifier in EPSS request')
    if not ids: return 0
    found=0
    for offset in range(0,len(ids),EPSS_BATCH_SIZE):
        batch=ids[offset:offset+EPSS_BATCH_SIZE]
        data=get_json_retry(EPSS+'?'+urlencode({'cve':','.join(batch),'limit':len(batch)}))
        if not isinstance(data.get('data'),list): raise ValueError('Invalid EPSS response')
        checked=now()
        returned={}
        with connect() as c:
            for r in data['data']:
                id=r.get('cve')
                if id not in batch: continue
                score=float(r['epss']); percentile=float(r['percentile'])
                if not (0<=score<=1 and 0<=percentile<=1): raise ValueError('Invalid EPSS metric')
                returned[id]={'score':score,'percentile':percentile,'date':r.get('date')}
            save_epss_scores(c,returned.items(),checked)
            save_epss_checks(c,batch,checked)
        found+=len(returned)
    if update_state:
        state('FIRST EPSS','ok',f'{found} scores returned for {len(ids)} checked records',processed=found)
    return found

@exclusive_sync
def sync_epss(*,limit=None,refresh_hours=24,report=lambda _:None):
    if limit is not None and (type(limit) is not int or limit<0):
        raise ValueError('EPSS limit must be a non-negative integer')
    if refresh_hours<=0:
        raise ValueError('EPSS refresh period must be positive')
    cutoff=(datetime.now(timezone.utc)-timedelta(hours=refresh_hours)).isoformat(timespec='seconds')
    with connect() as c:
        query='''SELECT c.id FROM cves c
            LEFT JOIN epss_checks x ON x.id=c.id
            LEFT JOIN epss e ON e.id=c.id
            WHERE COALESCE(x.checked,e.fetched,'')<?
            ORDER BY c.published DESC,c.id'''
        ids=[r[0] for r in c.execute(query+' LIMIT ?',(cutoff,limit))] if limit is not None else [r[0] for r in c.execute(query,(cutoff,))]
    scored=0
    try:
        for offset in range(0,len(ids),EPSS_BATCH_SIZE):
            batch=ids[offset:offset+EPSS_BATCH_SIZE]
            scored+=enrich_epss(batch,update_state=False)
            report(f'FIRST EPSS checked {min(offset+len(batch),len(ids))}/{len(ids)} records · {scored} scores')
        state('FIRST EPSS','ok',f'{scored} scores returned for {len(ids)} checked records',processed=scored)
    except Exception as exc:
        state('FIRST EPSS','error',source_error(exc),processed=scored)
        raise
    return {'checked':len(ids),'scored':scored,'without_score':len(ids)-scored}

def sync(days=7):
    from epss_bulk import sync_bulk
    result={}
    try:
        with sync_guard():
            for name, fn in [('CISA KEV',sync_kev),('NVD',lambda:sync_nvd(days,max_windows=1)),('FIRST EPSS',sync_bulk)]:
                try: result[name]=fn()
                except Exception as e:
                    detail=source_error(e); state(name,'error',detail); result[name]={'error':detail}
        return result
    except SyncBusy:
        return {'busy':True}

def source_error(exc):
    if isinstance(exc,RetryDeferred): return 'Provider Retry-After is still active.'
    if isinstance(exc,SyncBusy): return 'Synchronization is already running for this archive.'
    if isinstance(exc,HTTPError): return f'Provider returned HTTP {exc.code}. Retry synchronization later.'
    if isinstance(exc, RequestDeadline): return 'Provider exceeded the HTTP request deadline.'
    if isinstance(exc, TimeoutError) or (isinstance(exc, URLError) and isinstance(exc.reason, TimeoutError)):
        return 'Provider request timed out.'
    if isinstance(exc,OSError): return 'Provider connection failed. Check connectivity and retry.'
    return 'Source update failed validation or storage. Previous committed data is available.'

def latest_ids(limit):
    with connect() as c: return [r[0] for r in c.execute('SELECT id FROM cves ORDER BY published DESC LIMIT ?',(limit,))]

def row_record(row,kev,epss):
    item=json.loads(row['payload']); item['kev']=json.loads(kev['payload']) if kev else None; item['epss']=json.loads(epss['payload']) if epss else None
    return item

def local_detail(id):
    with connect() as c:
        row=c.execute('SELECT * FROM cves WHERE id=?',(id,)).fetchone()
        if not row: return None
        return row_record(row,c.execute('SELECT payload FROM kev WHERE id=?',(id,)).fetchone(),c.execute('SELECT payload FROM epss WHERE id=?',(id,)).fetchone())

def lookup(id):
    if not CVE_RE.fullmatch(id): raise ValueError('Invalid CVE ID')
    record=local_detail(id)
    if os.getenv('TC_OFFLINE')=='1':
        if record is None: raise ConnectionError('Offline mode')
        return record
    if record is None:
        with sync_guard():
            record=local_detail(id)
            if record is None:
                data=nvd({'cveId':id}); rows=data['vulnerabilities']
                if not rows: return None
                with connect() as c: save_cves(c,[normalize(x) for x in rows])
    with connect() as c:
        epss=c.execute('SELECT fetched FROM epss WHERE id=?',(id,)).fetchone()
        check=c.execute('SELECT checked FROM epss_checks WHERE id=?',(id,)).fetchone()
    cutoff=datetime.now(timezone.utc)-timedelta(hours=24)
    if (epss and datetime.fromisoformat(epss['fetched'])<cutoff) or (
        not epss and (not check or datetime.fromisoformat(check['checked'])<cutoff)
    ):
        try: enrich_epss([id])
        except SyncBusy: pass
        except (OSError,ValueError,KeyError) as exc: state('FIRST EPSS','error',source_error(exc))
    return local_detail(id)

SORTS={'published':'c.published DESC','oldest':'c.published ASC','modified':'c.modified DESC','score':'c.score DESC',
       # Relevance: exact ID, then ID prefix, then CISA KEV entries, then CVSS and recency. Uses stored fields only.
       'relevance':"CASE WHEN c.id=? THEN 0 WHEN c.id LIKE ? ESCAPE '!' THEN 1 WHEN k.id IS NOT NULL THEN 2 ELSE 3 END,c.score IS NULL,c.score DESC,c.published DESC"}

def _escape_like(value):
    return value.replace('!','!!').replace('%','!%').replace('_','!_')

def list_records(q='',severity='',known=False,page=1,limit=24,*,start='',end='',vendor='',product='',cwe='',category='',important=False,sort='published',compact=False):
    clauses=[]; args=[]
    if q:
        clauses.append('(c.id LIKE ? ESCAPE \'!\' OR c.description LIKE ? ESCAPE \'!\')'); term='%'+q.replace('!','!!').replace('%','!%').replace('_','!_')+'%'; args.extend([term,term])
    if severity: clauses.append('c.severity=?'); args.append(severity)
    if known: clauses.append('k.id IS NOT NULL')
    if important: clauses.append("(k.id IS NOT NULL OR c.severity='CRITICAL')")
    if start: clauses.append('c.published>=?'); args.append(start)
    if end: clauses.append('c.published<?'); args.append(end+'T24')
    if vendor or product:
        fields=[]
        if vendor: fields.append('p.vendor=?'); args.append(vendor.lower())
        if product: fields.append('p.product=?'); args.append(product.lower())
        clauses.append('EXISTS (SELECT 1 FROM cve_products p WHERE p.id=c.id AND '+' AND '.join(fields)+')')
    if cwe: clauses.append('EXISTS (SELECT 1 FROM cve_cwes w WHERE w.id=c.id AND w.cwe=?)'); args.append(cwe.upper())
    if category:
        import categorization
        predicate, values=categorization.vulnerability_condition(category)
        clauses.append(predicate); args.extend(values)
    where=' WHERE '+' AND '.join(clauses) if clauses else ''
    with connect() as c:
        base=' FROM cves c LEFT JOIN kev k ON k.id=c.id LEFT JOIN epss e ON e.id=c.id'+where
        total=c.execute('SELECT COUNT(*)'+base,args).fetchone()[0]
        order=' ORDER BY '+SORTS[sort]+',c.id LIMIT ? OFFSET ?'
        needle=(q or '').strip().upper()
        order_args=[needle,_escape_like(needle)+'%' if needle else ''] if sort=='relevance' else []
        page_args=args+order_args+[limit,(page-1)*limit]
        if compact:
            rows=c.execute('SELECT c.id,c.published,c.modified,c.score,c.severity,substr(c.description,1,320) AS description,k.id IS NOT NULL AS known,e.payload AS epss_payload FROM cves c LEFT JOIN kev k ON k.id=c.id LEFT JOIN epss e ON e.id=c.id'+where+order,page_args)
            items=[]
            for row in rows:
                item=dict(row)
                payload=item.pop('epss_payload')
                item['epss']=json.loads(payload) if payload else None
                items.append(item)
            return {'items':items,'total':total,'page':page,'limit':limit}
        rows=c.execute('SELECT c.*,k.payload AS kev_payload,e.payload AS epss_payload'+base+order,page_args).fetchall()
        items=[]
        for r in rows:
            item=json.loads(r['payload']); item['kev']=json.loads(r['kev_payload']) if r['kev_payload'] else None; item['epss']=json.loads(r['epss_payload']) if r['epss_payload'] else None
            items.append(item)
    return {'items':items,'total':total,'page':page,'limit':limit}

def storage_usage():
    paths={
        'database_bytes':DB,
        'wal_bytes':DB.with_name(DB.name+'-wal'),
        'shm_bytes':DB.with_name(DB.name+'-shm')
    }
    sizes={}
    for name,path in paths.items():
        try: sizes[name]=path.stat().st_size
        except FileNotFoundError: sizes[name]=0
    sizes['total_bytes']=sum(sizes.values())
    return sizes

def overview():
    with connect() as c:
        sources={r['name']:dict(r) for r in c.execute('SELECT s.*,p.count AS processed FROM sources s LEFT JOIN processed p USING(name)')}
        stats={
            'indexed':c.execute('SELECT COUNT(*) FROM cves').fetchone()[0],
            'critical':c.execute("SELECT COUNT(*) FROM cves WHERE severity='CRITICAL'").fetchone()[0],
            'known_indexed':c.execute('SELECT COUNT(*) FROM cves JOIN kev USING(id)').fetchone()[0],
            'kev_catalog':c.execute('SELECT COUNT(*) FROM kev').fetchone()[0],
            'cvss_scored':c.execute('SELECT COUNT(*) FROM cves WHERE score IS NOT NULL').fetchone()[0],
            'epss_scored':c.execute('SELECT COUNT(*) FROM cves JOIN epss USING(id)').fetchone()[0]
        }
        for name in ('NVD','NVD historical','CISA KEV','FIRST EPSS'):
            sources.setdefault(name,{'name':name,'status':'pending','last_success':None,'detail':'No successful synchronization yet'})
        for s in sources.values():
            if s.get('processed') is None and s['status']=='ok':
                count=re.match(r'^(\d+) (?:catalog entries|records processed|scores returned)',s['detail'] or '')
                s['processed']=int(count[1]) if count else None
        distribution={r[0]:r[1] for r in c.execute('SELECT severity,count(*) FROM cves GROUP BY severity')}
        today=datetime.now(timezone.utc).date()
        first=today-timedelta(days=29)
        days=dict(c.execute('SELECT substr(published,1,10),count(*) FROM cves WHERE published>=? AND published<? GROUP BY 1',(str(first),str(today+timedelta(days=1)))))
        trend=[{'date':str(first+timedelta(days=n)),'count':days.get(str(first+timedelta(days=n)),0)} for n in range(30)]
        coverage=dict(c.execute('SELECT min(published) AS earliest,max(published) AS latest FROM cves').fetchone())
        coverage['imports']=[dict(r) for r in c.execute('SELECT * FROM imports ORDER BY start,end')]
        coverage['by_year']=[dict(r) for r in c.execute('''SELECT substr(c.published,1,4) AS year,
            COUNT(*) AS indexed,SUM(c.score IS NOT NULL) AS scored,
            SUM(e.id IS NOT NULL) AS epss,SUM(k.id IS NOT NULL) AS kev
            FROM cves c LEFT JOIN epss e ON e.id=c.id LEFT JOIN kev k ON k.id=c.id
            WHERE c.published GLOB '[0-9][0-9][0-9][0-9]-*'
            GROUP BY substr(c.published,1,4) ORDER BY year DESC''')]
        coverage['runs']=[dict(r) for r in c.execute('SELECT * FROM import_runs ORDER BY id DESC LIMIT 20')]
        coverage['failed_attempts']=[dict(r) for r in c.execute(
            "SELECT * FROM source_attempts WHERE status!='ok' ORDER BY id DESC LIMIT 20")]
    coverage['storage']=storage_usage()
    return {'stats':stats,'sources':list(sources.values()),'syncing':LOCK.locked(),'severity':distribution,'trend':trend,'coverage':coverage,'scope':'Local coverage includes recent disclosures, modification updates, individual lookups and explicitly imported publication windows. Gaps between indexed dates are possible.'}
