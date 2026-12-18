"""Evidence-backed incident archive persistence and publication rules."""
import json
import re
import sqlite3
from datetime import date, datetime
from pathlib import Path
from urllib.parse import urlsplit

import intelligence as intel

ROOT = Path(__file__).resolve().parent
CURATED_CATALOG = ROOT / 'incident_data' / 'phase4a-reviewed.json'
PHASE4C_CURATED_CATALOG = ROOT / 'incident_data' / 'phase4c-reviewed.json'
SLUG_RE = re.compile(r'^[a-z0-9]+(?:-[a-z0-9]+)*$')
LOCAL_ID_RE = re.compile(r'^[a-z0-9][a-z0-9-]{0,95}$')
MITRE_ID_RE = re.compile(r'^T[0-9]{4}(?:\.[0-9]{3})?$')
CLAIM_STATUSES = {'confirmed', 'reported', 'disputed', 'unknown', 'editorial'}
INCIDENT_STATUSES = {'reviewed', 'mixed', 'contested'}
DATE_PRECISIONS = {'day', 'month', 'year'}
CLAIM_KINDS = {
    'editorial_summary', 'narrative', 'organization', 'sector', 'geography',
    'attribution', 'operational_impact', 'financial_impact', 'response',
    'recovery', 'lesson', 'related_cve', 'attack_relationship'
}


def _text(value, label, maximum=10000, *, required=True):
    if value is None and not required:
        return None
    if not isinstance(value, str) or (required and not value.strip()):
        raise ValueError(f'{label} must be a non-empty string')
    if len(value) > maximum or any(ord(char) < 32 and char not in '\r\n\t' for char in value):
        raise ValueError(f'{label} is too long or contains control characters')
    return value.strip()


def _identifier(value, label):
    if not isinstance(value, str) or not LOCAL_ID_RE.fullmatch(value):
        raise ValueError(f'Invalid {label}')
    return value


def _date(value, precision, label, *, required=False):
    if value is None and not required:
        return None
    if not isinstance(value, str):
        raise ValueError(f'Invalid {label}')
    try:
        if precision == 'day':
            parsed = date.fromisoformat(value)
            if parsed.isoformat() != value:
                raise ValueError
        elif precision == 'month':
            if not re.fullmatch(r'[0-9]{4}-(0[1-9]|1[0-2])', value):
                raise ValueError
        elif precision == 'year':
            if not re.fullmatch(r'[0-9]{4}', value):
                raise ValueError
        elif precision == 'range':
            if re.fullmatch(r'[0-9]{4}', value):
                pass
            elif re.fullmatch(r'[0-9]{4}-(0[1-9]|1[0-2])', value):
                pass
            else:
                parsed = date.fromisoformat(value)
                if parsed.isoformat() != value:
                    raise ValueError
        else:
            raise ValueError
    except ValueError as exc:
        raise ValueError(f'Invalid {label}') from exc
    return value


def valid_evidence_url(value):
    if not isinstance(value, str) or '\\' in value or any(ord(char) < 32 for char in value):
        return False
    try:
        parts = urlsplit(value)
        return (
            parts.scheme == 'https'
            and bool(parts.hostname)
            and parts.username is None
            and parts.password is None
            and parts.port in (None, 443)
            and '.' in parts.hostname
            and parts.hostname.lower() not in ('localhost', 'localhost.localdomain')
            and not parts.fragment
        )
    except ValueError:
        return False


def _timestamp(value, label, *, required=False):
    if value is None and not required:
        return None
    if not isinstance(value, str):
        raise ValueError(f'Invalid {label}')
    try:
        datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError as exc:
        raise ValueError(f'Invalid {label}') from exc
    return value


def validate_incident(payload, *, for_publication=False):
    if not isinstance(payload, dict):
        raise ValueError('Incident must be a JSON object')
    slug = _text(payload.get('slug'), 'slug', 100)
    if not SLUG_RE.fullmatch(slug):
        raise ValueError('Invalid incident slug')
    identifier = _identifier(payload.get('id'), 'incident identifier')
    title = _text(payload.get('title'), 'title', 240)
    category = _text(payload.get('category'), 'category', 80)
    precision = payload.get('date_precision')
    if precision not in {'day', 'month', 'year', 'range', 'unknown'}:
        raise ValueError('Invalid incident date precision')
    start = _date(payload.get('occurrence_start'), precision if precision != 'unknown' else '', 'occurrence start')
    end = _date(payload.get('occurrence_end'), precision if precision != 'unknown' else '', 'occurrence end')
    if precision == 'unknown' and (start is not None or end is not None):
        raise ValueError('Unknown date precision cannot include occurrence dates')
    if precision == 'range' and (start is None or end is None or start > end):
        raise ValueError('A date range needs ordered start and end values')
    if precision != 'range' and end is not None:
        raise ValueError('An occurrence end requires range precision')
    disclosed = _date(payload.get('disclosed_on'), 'day', 'public disclosure date')
    summary = _text(payload.get('editorial_summary'), 'editorial summary', 1400)
    narrative = _text(payload.get('narrative'), 'incident narrative', 10000)
    verification = payload.get('verification_status')
    if verification not in INCIDENT_STATUSES:
        raise ValueError('Invalid incident verification status')

    aliases = payload.get('aliases', [])
    evidence = payload.get('evidence', [])
    claims = payload.get('claims', [])
    events = payload.get('events', [])
    related_cves = payload.get('related_cves', [])
    techniques = payload.get('techniques', [])
    for label, rows in (
        ('aliases', aliases), ('evidence', evidence), ('claims', claims),
        ('events', events), ('related CVEs', related_cves), ('techniques', techniques)
    ):
        if not isinstance(rows, list) or len(rows) > 250:
            raise ValueError(f'Invalid {label}')

    normalized_aliases = []
    seen_aliases = set()
    for alias in aliases:
        value = _text(alias, 'incident alias', 240)
        key = value.casefold()
        if key == slug.casefold() or key in seen_aliases:
            raise ValueError('Duplicate incident alias')
        seen_aliases.add(key)
        normalized_aliases.append(value)

    evidence_ids = set()
    normalized_evidence = []
    for item in evidence:
        if not isinstance(item, dict):
            raise ValueError('Invalid evidence record')
        item_id = _identifier(item.get('id'), 'evidence identifier')
        if item_id in evidence_ids:
            raise ValueError('Duplicate evidence identifier')
        evidence_ids.add(item_id)
        url = _text(item.get('canonical_url'), 'evidence URL', 2048)
        if not valid_evidence_url(url):
            raise ValueError('Evidence URLs must be valid HTTPS URLs without credentials or fragments')
        source_status = item.get('verification_status')
        if source_status not in {'verified', 'reported', 'disputed'}:
            raise ValueError('Invalid source verification status')
        normalized_evidence.append({
            'id': item_id,
            'source_organization': _text(item.get('source_organization'), 'source organization', 160),
            'source_title': _text(item.get('source_title'), 'source title', 300),
            'canonical_url': url,
            'published_at': _date(item.get('published_at'), 'day', 'source publication date'),
            'modified_at': _date(item.get('modified_at'), 'day', 'source modification date'),
            'retrieved_at': _timestamp(item.get('retrieved_at'), 'source retrieval timestamp', required=True),
            'locator': _text(item.get('locator'), 'evidence locator', 500),
            'excerpt': _text(item.get('excerpt'), 'source excerpt', 360, required=False),
            'verification_status': source_status
        })

    claim_ids = set()
    normalized_claims = []
    for claim in claims:
        if not isinstance(claim, dict):
            raise ValueError('Invalid claim')
        claim_id = _identifier(claim.get('id'), 'claim identifier')
        if claim_id in claim_ids:
            raise ValueError('Duplicate claim identifier')
        claim_ids.add(claim_id)
        kind = claim.get('kind')
        status = claim.get('verification_status')
        if kind not in CLAIM_KINDS or status not in CLAIM_STATUSES:
            raise ValueError('Invalid claim kind or verification status')
        references = claim.get('evidence', [])
        if not isinstance(references, list) or len(references) > 100:
            raise ValueError('Invalid claim evidence references')
        if len(set(references)) != len(references) or any(ref not in evidence_ids for ref in references):
            raise ValueError('Claim references unknown or duplicate evidence')
        amount = claim.get('numeric_value')
        currency = claim.get('currency')
        value_date = claim.get('value_date')
        if any(value is not None for value in (amount, currency, value_date)):
            if not isinstance(amount, str) or not re.fullmatch(r'(?:0|[1-9][0-9]*)(?:\.[0-9]{1,4})?', amount):
                raise ValueError('Financial values must use a decimal string')
            if not isinstance(currency, str) or not re.fullmatch(r'[A-Z]{3}', currency):
                raise ValueError('Financial impact requires an ISO currency')
            value_date = _date(value_date, 'day', 'financial impact date', required=True)
        normalized_claims.append({
            'id': claim_id,
            'kind': kind,
            'claim_text': _text(claim.get('claim_text'), 'claim text', 2400),
            'verification_status': status,
            'numeric_value': amount,
            'currency': currency,
            'value_date': value_date,
            'evidence': references
        })

    normalized_events = []
    event_ids = set()
    for event in events:
        if not isinstance(event, dict):
            raise ValueError('Invalid timeline event')
        event_id = _identifier(event.get('id'), 'timeline event identifier')
        if event_id in event_ids:
            raise ValueError('Duplicate timeline event identifier')
        event_ids.add(event_id)
        event_precision = event.get('date_precision')
        if event_precision not in DATE_PRECISIONS | {'range'}:
            raise ValueError('Invalid timeline date precision')
        occurred = _date(event.get('occurred_on'), event_precision, 'timeline date', required=True)
        ended = _date(event.get('ended_on'), event_precision, 'timeline end date')
        if event_precision == 'range' and (ended is None or occurred > ended):
            raise ValueError('Timeline range needs ordered start and end values')
        if event_precision != 'range' and ended is not None:
            raise ValueError('Timeline end date requires range precision')
        status = event.get('verification_status')
        if status not in {'confirmed', 'reported', 'disputed', 'editorial'}:
            raise ValueError('Invalid timeline verification status')
        references = event.get('evidence', [])
        if not isinstance(references, list) or len(set(references)) != len(references):
            raise ValueError('Invalid timeline evidence references')
        if any(ref not in evidence_ids for ref in references):
            raise ValueError('Timeline event references unknown evidence')
        position = event.get('position', 0)
        if type(position) is not int or not 0 <= position <= 10000:
            raise ValueError('Invalid timeline position')
        normalized_events.append({
            'id': event_id, 'occurred_on': occurred, 'ended_on': ended,
            'date_precision': event_precision,
            'event_type': _text(event.get('event_type'), 'timeline event type', 40),
            'title': _text(event.get('title'), 'timeline title', 240),
            'narrative': _text(event.get('narrative'), 'timeline narrative', 1400),
            'verification_status': status, 'position': position, 'evidence': references
        })

    normalized_cves = []
    seen_cves = set()
    for item in related_cves:
        if not isinstance(item, dict):
            raise ValueError('Invalid related CVE')
        cve_id = _text(item.get('cve_id'), 'related CVE identifier', 32).upper()
        claim_id = item.get('claim_id')
        if not intel.CVE_RE.fullmatch(cve_id) or cve_id in seen_cves or claim_id not in claim_ids:
            raise ValueError('Invalid or duplicate related CVE')
        if next(claim['kind'] for claim in normalized_claims if claim['id'] == claim_id) != 'related_cve':
            raise ValueError('Related CVEs require a related_cve claim')
        seen_cves.add(cve_id)
        normalized_cves.append({'cve_id': cve_id, 'claim_id': claim_id})

    normalized_techniques = []
    seen_techniques = set()
    for item in techniques:
        if not isinstance(item, dict):
            raise ValueError('Invalid ATT&CK relationship')
        technique_id = _text(item.get('technique_id'), 'ATT&CK technique identifier', 12)
        claim_id = item.get('claim_id')
        if not MITRE_ID_RE.fullmatch(technique_id) or technique_id in seen_techniques or claim_id not in claim_ids:
            raise ValueError('Invalid or duplicate ATT&CK relationship')
        if next(claim['kind'] for claim in normalized_claims if claim['id'] == claim_id) != 'attack_relationship':
            raise ValueError('ATT&CK relationships require an attack_relationship claim')
        seen_techniques.add(technique_id)
        normalized_techniques.append({
            'technique_id': technique_id,
            'name': _text(item.get('name'), 'ATT&CK technique name', 180),
            'relationship': _text(item.get('relationship'), 'ATT&CK relationship', 500),
            'claim_id': claim_id
        })

    result = {
        'id': identifier, 'slug': slug, 'title': title, 'category': category,
        'occurrence_start': start, 'occurrence_end': end, 'date_precision': precision,
        'disclosed_on': disclosed, 'editorial_summary': summary, 'narrative': narrative,
        'verification_status': verification, 'aliases': normalized_aliases,
        'evidence': normalized_evidence, 'claims': normalized_claims,
        'events': normalized_events, 'related_cves': normalized_cves,
        'techniques': normalized_techniques
    }
    if for_publication:
        if not result['evidence']:
            raise ValueError('Published incidents require source evidence')
        if not result['claims'] or any(not claim['evidence'] for claim in result['claims']):
            raise ValueError('Every published claim must reference supporting evidence')
        if not result['events'] or any(not event['evidence'] for event in result['events']):
            raise ValueError('Every published timeline event must reference supporting evidence')
        if not any(claim['kind'] == 'editorial_summary' for claim in result['claims']):
            raise ValueError('Published incidents require an evidence-linked editorial summary claim')
        if not any(claim['kind'] == 'narrative' for claim in result['claims']):
            raise ValueError('Published incidents require an evidence-linked narrative claim')
    return result


def _payload_snapshot(payload):
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def _insert_revision(connection, incident_id, revision, status, snapshot, note):
    connection.execute(
        'INSERT INTO incident_revisions(incident_id,revision,status,snapshot_json,note,created_at) VALUES(?,?,?,?,?,?)',
        (incident_id, revision, status, snapshot, note, intel.now())
    )


def _save_draft(connection, payload):
    item = validate_incident(payload)
    snapshot = _payload_snapshot(item)
    existing = connection.execute(
        'SELECT id,slug,revision,status FROM incidents WHERE id=? OR slug=?',
        (item['id'], item['slug'])
    ).fetchall()
    if len(existing) > 1 or existing and (
        existing[0]['id'] != item['id'] or existing[0]['slug'] != item['slug']
    ):
        raise ValueError('Incident identifier or slug already belongs to another record')

    now = intel.now()
    if existing:
        row = existing[0]
        previous = connection.execute(
            'SELECT snapshot_json FROM incident_revisions WHERE incident_id=? ORDER BY revision DESC LIMIT 1',
            (item['id'],)
        ).fetchone()
        if previous and previous['snapshot_json'] == snapshot:
            return {'id': item['id'], 'slug': item['slug'], 'revision': row['revision'], 'status': row['status'], 'changed': False}
        revision = row['revision'] + 1
        connection.execute(
            '''UPDATE incidents SET title=?,category=?,occurrence_start=?,occurrence_end=?,date_precision=?,
            disclosed_on=?,editorial_summary=?,narrative=?,verification_status=?,status='draft',
            published_at=NULL,revision=?,updated_at=? WHERE id=?''',
            (item['title'], item['category'], item['occurrence_start'], item['occurrence_end'],
             item['date_precision'], item['disclosed_on'], item['editorial_summary'], item['narrative'],
             item['verification_status'], revision, now, item['id'])
        )
        for table in ('incident_aliases', 'incident_related_cves', 'incident_techniques',
                      'incident_timeline_events', 'incident_claims', 'incident_evidence'):
            connection.execute(f'DELETE FROM {table} WHERE incident_id=?', (item['id'],))
    else:
        revision = 1
        connection.execute(
            '''INSERT INTO incidents(id,slug,title,category,occurrence_start,occurrence_end,date_precision,
            disclosed_on,editorial_summary,narrative,verification_status,status,published_at,revision,created_at,updated_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,'draft',NULL,?,?,?)''',
            (item['id'], item['slug'], item['title'], item['category'], item['occurrence_start'],
             item['occurrence_end'], item['date_precision'], item['disclosed_on'], item['editorial_summary'],
             item['narrative'], item['verification_status'], revision, now, now)
        )

    connection.executemany(
        'INSERT INTO incident_aliases(incident_id,alias) VALUES(?,?)',
        [(item['id'], alias) for alias in item['aliases']]
    )
    connection.executemany(
        '''INSERT INTO incident_evidence(id,incident_id,source_organization,source_title,canonical_url,
        published_at,modified_at,retrieved_at,locator,excerpt,verification_status)
        VALUES(?,?,?,?,?,?,?,?,?,?,?)''',
        [(e['id'], item['id'], e['source_organization'], e['source_title'], e['canonical_url'],
          e['published_at'], e['modified_at'], e['retrieved_at'], e['locator'], e['excerpt'],
          e['verification_status']) for e in item['evidence']]
    )
    connection.executemany(
        '''INSERT INTO incident_claims(id,incident_id,kind,claim_text,verification_status,
        numeric_value,currency,value_date) VALUES(?,?,?,?,?,?,?,?)''',
        [(claim['id'], item['id'], claim['kind'], claim['claim_text'], claim['verification_status'],
          claim['numeric_value'], claim['currency'], claim['value_date']) for claim in item['claims']]
    )
    connection.executemany(
        'INSERT INTO incident_claim_evidence(claim_id,evidence_id) VALUES(?,?)',
        [(claim['id'], evidence_id) for claim in item['claims'] for evidence_id in claim['evidence']]
    )
    connection.executemany(
        '''INSERT INTO incident_timeline_events(id,incident_id,occurred_on,ended_on,date_precision,
        event_type,title,narrative,verification_status,position) VALUES(?,?,?,?,?,?,?,?,?,?)''',
        [(event['id'], item['id'], event['occurred_on'], event['ended_on'], event['date_precision'],
          event['event_type'], event['title'], event['narrative'], event['verification_status'],
          event['position']) for event in item['events']]
    )
    connection.executemany(
        'INSERT INTO incident_event_evidence(event_id,evidence_id) VALUES(?,?)',
        [(event['id'], evidence_id) for event in item['events'] for evidence_id in event['evidence']]
    )
    connection.executemany(
        'INSERT INTO incident_related_cves(incident_id,cve_id,claim_id) VALUES(?,?,?)',
        [(item['id'], cve['cve_id'], cve['claim_id']) for cve in item['related_cves']]
    )
    connection.executemany(
        'INSERT INTO incident_techniques(incident_id,technique_id,name,relationship,claim_id) VALUES(?,?,?,?,?)',
        [(item['id'], technique['technique_id'], technique['name'], technique['relationship'],
          technique['claim_id']) for technique in item['techniques']]
    )
    _insert_revision(connection, item['id'], revision, 'draft', snapshot, 'Draft saved')
    return {'id': item['id'], 'slug': item['slug'], 'revision': revision, 'status': 'draft', 'changed': True}


def save_draft(payload):
    with intel.connect() as connection:
        return _save_draft(connection, payload)


def _record_payload(connection, incident_id):
    row = connection.execute(
        'SELECT snapshot_json FROM incident_revisions WHERE incident_id=? ORDER BY revision DESC LIMIT 1',
        (incident_id,)
    ).fetchone()
    if not row:
        raise ValueError('Incident revision is unavailable')
    return json.loads(row['snapshot_json'])


def _publish(connection, slug):
    row = connection.execute('SELECT * FROM incidents WHERE slug=?', (slug,)).fetchone()
    if not row:
        return None
    if row['status'] == 'published':
        return {'id': row['id'], 'slug': slug, 'revision': row['revision'], 'status': 'published', 'changed': False}
    payload = validate_incident(_record_payload(connection, row['id']), for_publication=True)
    published_at = intel.now()
    revision = row['revision'] + 1
    connection.execute(
        "UPDATE incidents SET status='published',published_at=?,revision=?,updated_at=? WHERE id=?",
        (published_at, revision, published_at, row['id'])
    )
    _insert_revision(connection, row['id'], revision, 'published', _payload_snapshot(payload), 'Published after evidence validation')
    return {'id': row['id'], 'slug': slug, 'revision': revision, 'status': 'published', 'changed': True}


def publish_incident(slug):
    if not isinstance(slug, str) or not SLUG_RE.fullmatch(slug):
        raise ValueError('Invalid incident slug')
    with intel.connect() as connection:
        return _publish(connection, slug)


def seed_reviewed_catalog():
    with CURATED_CATALOG.open(encoding='utf-8') as stream:
        catalog = json.load(stream)
    if not isinstance(catalog, list) or len(catalog) != 4:
        raise ValueError('The reviewed incident catalog must contain exactly four records')
    results = []
    with intel.connect() as connection:
        for payload in catalog:
            result = _save_draft(connection, payload)
            published = _publish(connection, result['slug'])
            if published is None:
                raise RuntimeError('Reviewed incident could not be published')
            results.append(published)
    return results


def seed_phase4c_reviewed_catalog():
    with PHASE4C_CURATED_CATALOG.open(encoding='utf-8') as stream:
        catalog = json.load(stream)
    expected = {
        'php-git-server-compromise-2021',
        'php-cgi-cve-2024-4577-exploitation-reports',
    }
    if (not isinstance(catalog, list) or len(catalog) != len(expected)
            or any(not isinstance(item, dict) for item in catalog)
            or {item.get('slug') for item in catalog} != expected):
        raise ValueError('The Phase 4C reviewed catalog does not match its approved incident set')
    results = []
    with intel.connect() as connection:
        for payload in catalog:
            result = _save_draft(connection, payload)
            published = _publish(connection, result['slug'])
            if published is None:
                raise RuntimeError('Reviewed Phase 4C incident could not be published')
            results.append(published)
    return results


def _evidence(connection, incident_id):
    return [dict(row) for row in connection.execute(
        'SELECT id,source_organization,source_title,canonical_url,published_at,modified_at,retrieved_at,locator,excerpt,verification_status '
        'FROM incident_evidence WHERE incident_id=? ORDER BY source_organization,source_title,id',
        (incident_id,)
    )]


def _linked_evidence(connection, table, key_column, key):
    if table not in ('incident_claim_evidence', 'incident_event_evidence'):
        raise ValueError('Unsupported evidence relationship')
    return [dict(row) for row in connection.execute(
        f'''SELECT e.id,e.source_organization,e.source_title,e.canonical_url,e.published_at,e.modified_at,
        e.retrieved_at,e.locator,e.excerpt,e.verification_status
        FROM {table} link JOIN incident_evidence e ON e.id=link.evidence_id
        WHERE link.{key_column}=? ORDER BY e.source_organization,e.source_title,e.id''',
        (key,)
    )]


def _day_floor(expression):
    """Earliest calendar day a year, month or day value can mean, so mixed precisions sort together."""
    return (f"CASE length({expression}) WHEN 4 THEN {expression}||'-01-01' "
            f"WHEN 7 THEN {expression}||'-01' ELSE {expression} END")


# When the incident happened: its recorded occurrence start; for a case whose occurrence date
# the sources leave unknown, the earliest dated event its sources record (shown as "first
# documented", never as an occurrence date).
CHRONOLOGY = (f"COALESCE({_day_floor('i.occurrence_start')},"
              f"(SELECT MIN({_day_floor('e.occurred_on')}) FROM incident_timeline_events e WHERE e.incident_id=i.id),"
              f"{_day_floor('i.disclosed_on')})")
CHRONOLOGY_BASIS = ("CASE WHEN i.occurrence_start IS NOT NULL THEN 'occurrence' "
                    "WHEN EXISTS(SELECT 1 FROM incident_timeline_events e WHERE e.incident_id=i.id) "
                    "OR i.disclosed_on IS NOT NULL THEN 'first_documented' ELSE 'unknown' END")
INCIDENT_ORDERS = {
    'newest': f"CASE WHEN {CHRONOLOGY} IS NULL THEN 1 ELSE 0 END,{CHRONOLOGY} DESC,"
              f"{_day_floor('COALESCE(i.occurrence_end,i.occurrence_start)')} DESC,i.slug",
    'oldest': f"CASE WHEN {CHRONOLOGY} IS NULL THEN 1 ELSE 0 END,{CHRONOLOGY} ASC,"
              f"{_day_floor('COALESCE(i.occurrence_end,i.occurrence_start)')} ASC,i.slug",
}


def incident_list(*, q='', category='', year='', sector='', after='', before='', cve='', page=1, limit=12, order='newest'):
    if order not in INCIDENT_ORDERS:
        raise ValueError('Invalid incident ordering')
    clauses = ["i.status='published'"]
    args = []
    if q:
        term = '%' + q.replace('!', '!!').replace('%', '!%').replace('_', '!_') + '%'
        clauses.append('''(i.title LIKE ? ESCAPE '!' OR i.editorial_summary LIKE ? ESCAPE '!'
            OR i.category LIKE ? ESCAPE '!' OR EXISTS(
            SELECT 1 FROM incident_aliases a WHERE a.incident_id=i.id AND a.alias LIKE ? ESCAPE '!'))''')
        args.extend([term, term, term, term])
    if category:
        import categorization
        predicate, values = categorization.incident_condition(category)
        clauses.append(predicate)
        args.extend(values)
    if year:
        clauses.append(f'substr({CHRONOLOGY},1,4)=?')
        args.append(year)
    if sector:
        term = '%' + sector.replace('!', '!!').replace('%', '!%').replace('_', '!_') + '%'
        clauses.append('''EXISTS (SELECT 1 FROM incident_claims s
            WHERE s.incident_id=i.id AND s.kind='sector'
            AND s.verification_status IN ('confirmed','reported')
            AND lower(s.claim_text) LIKE lower(?) ESCAPE '!')''')
        args.append(term)
    if after:
        # A partial year/month can overlap an exact lower date without claiming a day.
        end = 'COALESCE(i.occurrence_end,i.occurrence_start)'
        clauses.append(f"""CASE length({end}) WHEN 4 THEN {end}||'-12-31'
                           WHEN 7 THEN {end}||'-31' ELSE {end} END >= ?""")
        args.append(after)
    if before:
        clauses.append("""CASE length(i.occurrence_start) WHEN 4 THEN i.occurrence_start||'-01-01'
                          WHEN 7 THEN i.occurrence_start||'-01' ELSE i.occurrence_start END <= ?""")
        args.append(before)
    if cve:
        clauses.append("""EXISTS (SELECT 1 FROM incident_related_cves r
            JOIN incident_claims c ON c.id=r.claim_id AND c.incident_id=i.id
            JOIN incident_claim_evidence l ON l.claim_id=c.id
            JOIN incident_evidence e ON e.id=l.evidence_id AND e.incident_id=i.id
            WHERE r.incident_id=i.id AND r.cve_id=? AND c.verification_status IN ('confirmed','reported')
                  AND e.verification_status!='disputed')""")
        args.append(cve)
    where = ' WHERE ' + ' AND '.join(clauses)
    with intel.connect() as connection:
        connection.execute('BEGIN')
        total = connection.execute('SELECT COUNT(*) FROM incidents i' + where, args).fetchone()[0]
        rows = connection.execute(
            '''SELECT i.id,i.slug,i.title,i.category,i.occurrence_start,i.occurrence_end,
            i.date_precision,i.disclosed_on,i.editorial_summary,i.verification_status,i.published_at,i.revision,
            ''' + CHRONOLOGY + ' AS chronology_date,' + CHRONOLOGY_BASIS + ''' AS chronology_basis
            FROM incidents i''' + where + f' ORDER BY {INCIDENT_ORDERS[order]} LIMIT ? OFFSET ?',
            args + [limit, (page - 1) * limit]
        )
        items = [dict(row) for row in rows]
        for item in items:
            item['aliases'] = [row[0] for row in connection.execute(
                'SELECT alias FROM incident_aliases WHERE incident_id=? ORDER BY alias COLLATE NOCASE',
                (item['id'],)
            )]
            item['related_cve_count'] = connection.execute(
                'SELECT COUNT(*) FROM incident_related_cves WHERE incident_id=?', (item['id'],)
            ).fetchone()[0]
            item['sources'] = _documenting_sources(connection, item['id'])
    return {'items': items, 'total': total, 'page': page, 'limit': limit}


def _documenting_sources(connection, incident_id, limit=4):
    """The organizations whose non-disputed evidence documents a case, most-cited first."""
    rows = connection.execute(
        '''SELECT source_organization AS organization,MIN(canonical_url) AS url,COUNT(*) AS documents
        FROM incident_evidence WHERE incident_id=? AND verification_status!='disputed'
        GROUP BY source_organization ORDER BY documents DESC,source_organization LIMIT ?''',
        (incident_id, limit),
    )
    return [{'organization': row['organization'], 'url': row['url']} for row in rows]


def incident_coverage():
    with intel.connect() as connection:
        total = connection.execute("SELECT COUNT(*) FROM incidents WHERE status='published'").fetchone()[0]
        by_year = [dict(row) for row in connection.execute(
            f'''SELECT substr({CHRONOLOGY},1,4) AS year,COUNT(*) AS incidents
            FROM incidents i WHERE i.status='published' AND {CHRONOLOGY} IS NOT NULL
            GROUP BY 1 ORDER BY year'''
        )]
        categories = [dict(row) for row in connection.execute(
            '''SELECT category,COUNT(*) AS incidents FROM incidents
            WHERE status='published' GROUP BY category ORDER BY category'''
        )]
        bounds = connection.execute(
            f"SELECT MIN({CHRONOLOGY}),MAX({CHRONOLOGY}) FROM incidents i WHERE i.status='published'"
        ).fetchone()
    return {'published': total, 'by_year': by_year, 'categories': categories,
            'earliest': bounds[0], 'latest': bounds[1]}


def incident_detail(slug):
    if not isinstance(slug, str) or not SLUG_RE.fullmatch(slug):
        raise ValueError('Invalid incident slug')
    with intel.connect() as connection:
        row = connection.execute(
            "SELECT * FROM incidents WHERE slug=? AND status='published'", (slug,)
        ).fetchone()
        if not row:
            return None
        item = dict(row)
        item['aliases'] = [record[0] for record in connection.execute(
            'SELECT alias FROM incident_aliases WHERE incident_id=? ORDER BY alias COLLATE NOCASE',
            (item['id'],)
        )]
        item['evidence'] = _evidence(connection, item['id'])
        item['claims'] = [dict(claim) for claim in connection.execute(
            'SELECT id,kind,claim_text,verification_status,numeric_value,currency,value_date '
            'FROM incident_claims WHERE incident_id=? ORDER BY kind,id', (item['id'],)
        )]
        for claim in item['claims']:
            claim['evidence'] = _linked_evidence(connection, 'incident_claim_evidence', 'claim_id', claim['id'])
        item['timeline'] = [dict(event) for event in connection.execute(
            '''SELECT id,occurred_on,ended_on,date_precision,event_type,title,narrative,
            verification_status,position FROM incident_timeline_events
            WHERE incident_id=? ORDER BY occurred_on,position,id''', (item['id'],)
        )]
        for event in item['timeline']:
            event['evidence'] = _linked_evidence(connection, 'incident_event_evidence', 'event_id', event['id'])
        item['related_cves'] = _related_cves(connection, item['id'])
        item['related_cve_count'] = len(item['related_cves'])
        item['techniques'] = _techniques(connection, item['id'])
        return item


def incident_timeline(slug):
    record = incident_detail(slug)
    return None if record is None else record['timeline']


def incident_evidence(slug):
    record = incident_detail(slug)
    return None if record is None else record['evidence']


def _related_cves(connection, incident_id):
    results = []
    for row in connection.execute(
        '''SELECT rel.cve_id,claim.claim_text,claim.verification_status,c.description,c.severity,c.score
        FROM incident_related_cves rel
        JOIN incident_claims claim ON claim.id=rel.claim_id
        LEFT JOIN cves c ON c.id=rel.cve_id
        WHERE rel.incident_id=? ORDER BY rel.cve_id''', (incident_id,)
    ):
        results.append({
            'id': row['cve_id'],
            'nvd_url': 'https://nvd.nist.gov/vuln/detail/' + row['cve_id'],
            'indexed': row['description'] is not None,
            'description': row['description'],
            'severity': row['severity'],
            'score': row['score'],
            'claim': row['claim_text'],
            'verification_status': row['verification_status']
        })
    return results


def incident_related_cves(slug):
    if not isinstance(slug, str) or not SLUG_RE.fullmatch(slug):
        raise ValueError('Invalid incident slug')
    with intel.connect() as connection:
        row = connection.execute(
            "SELECT id FROM incidents WHERE slug=? AND status='published'", (slug,)
        ).fetchone()
        return None if not row else _related_cves(connection, row['id'])


def _techniques(connection, incident_id):
    return [dict(row) | {'url': 'https://attack.mitre.org/techniques/' + row['technique_id'] + '/'} for row in connection.execute(
        '''SELECT t.technique_id,t.name,t.relationship,c.claim_text,c.verification_status
        FROM incident_techniques t JOIN incident_claims c ON c.id=t.claim_id
        WHERE t.incident_id=? ORDER BY t.technique_id''', (incident_id,)
    )]


def list_candidates(*, status='unreviewed', limit=100):
    with intel.connect() as connection:
        return [dict(row) for row in connection.execute(
            '''SELECT id,provider,source_url,source_title,published_at,discovered_at,status,review_note
            FROM incident_candidates WHERE status=? ORDER BY discovered_at DESC,id DESC LIMIT ?''',
            (status, limit)
        )]


def record_provider_run(provider, started_at, *, candidates=None, error=None, checkpoint=None):
    rows = candidates or []
    with intel.connect() as connection:
        status = 'failed' if error else 'ok'
        connection.execute(
            '''INSERT INTO incident_provider_runs(provider,started_at,completed_at,status,discovered,detail)
            VALUES(?,?,?,?,?,?)''',
            (provider, started_at, intel.now(), status, 0 if error else len(rows),
             intel.source_error(error) if error else json.dumps({'checkpoint':checkpoint or {},'entries':len(rows)}))
        )
        if not error:
            connection.executemany(
                '''INSERT INTO incident_candidates(provider,source_url,source_title,published_at,discovered_at,status)
                VALUES(?,?,?,?,?,'unreviewed') ON CONFLICT(provider,source_url) DO UPDATE SET
                source_title=excluded.source_title,published_at=excluded.published_at,
                discovered_at=excluded.discovered_at,status='unreviewed',review_note=NULL
                WHERE incident_candidates.source_title!=excluded.source_title
                OR incident_candidates.published_at IS NOT excluded.published_at''',
                [('CISA' if provider=='CISA RSS' else provider, row['source_url'], row['source_title'], row.get('published_at'),
                  intel.now()) for row in rows]
            )
        return {'provider': provider, 'status': status, 'discovered': len(rows) if not error else 0}


def revision_history(slug):
    if not isinstance(slug, str) or not SLUG_RE.fullmatch(slug):
        raise ValueError('Invalid incident slug')
    with intel.connect() as connection:
        row = connection.execute('SELECT id FROM incidents WHERE slug=?', (slug,)).fetchone()
        if not row:
            return None
        return [dict(item) for item in connection.execute(
            '''SELECT revision,status,note,created_at FROM incident_revisions
            WHERE incident_id=? ORDER BY revision''', (row['id'],)
        )]
