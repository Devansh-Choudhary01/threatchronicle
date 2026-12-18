"""Threat map: documented country targeting, national response teams, active malware and exploited CVEs.

Every value comes from a cited public source:

- MITRE ATT&CK Enterprise (campaigns, attributed groups, software they used)
- MISP galaxy threat-actor cluster (CFR-derived suspected victim countries per actor)
- FIRST team directory (member CSIRTs per country, with public contact details)
- abuse.ch ThreatFox (IOC submissions in the last 7 days; optional, needs a free Auth-Key)
- CISA KEV and FIRST EPSS, already stored in the archive database
- Published ThreatChronicle incident case files (geography, attribution and response claims)

External sources are reduced to small records and kept in a JSON snapshot beside the database. A failed or
invalid download keeps the last good snapshot. Nothing here infers an attack, a victim or a response that a
source does not state; absent values are returned as null so the interface can show them as not documented.
"""
import json
import os
import re
import threading
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request

import intelligence as intel
from sync_runtime import emit

ROOT = Path(__file__).resolve().parent
COUNTRIES_FILE = ROOT / 'reference' / 'countries.json'
ISO_RE = re.compile(r'^[A-Z]{2}$')
KEV_WINDOW_DAYS = 90
CAMPAIGN_WINDOW_DAYS = 730
MAX_DOWNLOAD = 160 * 1024 * 1024
USER_AGENT = 'ThreatChronicle/0.1 (educational threat intelligence; threat map)'

SOURCES = {
    'attack': {
        'name': 'MITRE ATT&CK Enterprise',
        'url': 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json',
        'home': 'https://attack.mitre.org/campaigns/',
        'terms': 'ATT&CK terms of use (royalty-free, attribution required)',
        'hours': 72,
    },
    'misp': {
        'name': 'MISP galaxy threat actors',
        'url': 'https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json',
        'home': 'https://github.com/MISP/misp-galaxy',
        'terms': 'CC0 / BSD-2-Clause; victim countries are from the CFR Cyber Operations Tracker',
        'hours': 24,
    },
    'first': {
        'name': 'FIRST team directory',
        'url': 'https://api.first.org/data/v1/teams?limit=1000',
        'home': 'https://www.first.org/members/teams/',
        'terms': 'Public FIRST API',
        'hours': 24,
    },
    'threatfox': {
        'name': 'abuse.ch ThreatFox',
        'url': 'https://threatfox-api.abuse.ch/api/v1/',
        'home': 'https://threatfox.abuse.ch/',
        'terms': 'abuse.ch terms of use; free Auth-Key required (TC_ABUSECH_AUTH_KEY)',
        'hours': 1,
    },
}

# Common weakness names from the MITRE CWE list (reference labels, not intelligence).
CWE_NAMES = {
    'CWE-20': 'Improper input validation', 'CWE-22': 'Path traversal', 'CWE-23': 'Relative path traversal',
    'CWE-77': 'Command injection', 'CWE-78': 'OS command injection', 'CWE-79': 'Cross-site scripting',
    'CWE-88': 'Argument injection', 'CWE-89': 'SQL injection', 'CWE-94': 'Code injection',
    'CWE-119': 'Memory buffer bounds', 'CWE-120': 'Classic buffer overflow', 'CWE-121': 'Stack-based buffer overflow',
    'CWE-122': 'Heap-based buffer overflow', 'CWE-125': 'Out-of-bounds read', 'CWE-190': 'Integer overflow',
    'CWE-200': 'Information exposure', 'CWE-269': 'Improper privilege management', 'CWE-284': 'Improper access control',
    'CWE-285': 'Improper authorization', 'CWE-287': 'Improper authentication', 'CWE-288': 'Authentication bypass',
    'CWE-290': 'Authentication bypass by spoofing', 'CWE-306': 'Missing authentication', 'CWE-312': 'Cleartext storage',
    'CWE-345': 'Insufficient verification of data authenticity', 'CWE-352': 'Cross-site request forgery',
    'CWE-362': 'Race condition', 'CWE-400': 'Uncontrolled resource consumption', 'CWE-416': 'Use after free',
    'CWE-427': 'Uncontrolled search path', 'CWE-434': 'Unrestricted file upload', 'CWE-476': 'NULL pointer dereference',
    'CWE-502': 'Deserialization of untrusted data', 'CWE-601': 'Open redirect', 'CWE-611': 'XML external entity',
    'CWE-639': 'Authorization bypass via user-controlled key', 'CWE-668': 'Exposure to wrong sphere',
    'CWE-693': 'Protection mechanism failure', 'CWE-787': 'Out-of-bounds write', 'CWE-798': 'Hard-coded credentials',
    'CWE-843': 'Type confusion', 'CWE-862': 'Missing authorization', 'CWE-863': 'Incorrect authorization',
    'CWE-918': 'Server-side request forgery', 'CWE-1321': 'Prototype pollution',
}

# Names that are also common words, people or U.S. states are matched only in structured fields.
AMBIGUOUS_NAMES = {'Georgia', 'Jordan', 'Chad', 'Guinea', 'Niger', 'Turkey', 'Wales', 'Congo', 'Dominica'}
# A country written as an actor's origin ("Russia's SVR", "China-nexus") is not a target.
ORIGIN_SUFFIX = re.compile(r"^(?:'s|’s|[- ](?:based|nexus|linked|sponsored|aligned|backed|affiliated|origin)\b)", re.I)

_lock = threading.Lock()
_refreshing = threading.Event()
_memo = {}


def utc_now():
    return datetime.now(timezone.utc)


def cache_path():
    database = intel.DB.resolve()
    return database.with_name(database.name + '.threatmap.json')


# ----------------------------------------------------------------------------- country reference

def countries():
    if 'countries' not in _memo:
        rows = json.loads(COUNTRIES_FILE.read_text(encoding='utf-8'))['countries']
        _memo['countries'] = {row['iso']: row for row in rows}
    return _memo['countries']


def _name_index():
    if 'names' not in _memo:
        index = {}
        for iso, row in countries().items():
            for alias in row['aliases']:
                index.setdefault(alias.casefold(), iso)
        _memo['names'] = index
    return _memo['names']


def iso_for_name(name):
    if not isinstance(name, str):
        return None
    return _name_index().get(name.strip().casefold())


def _text_pattern():
    if 'pattern' not in _memo:
        names = sorted({alias for row in countries().values() for alias in row['aliases']
                        if alias not in AMBIGUOUS_NAMES and len(alias) > 2}, key=len, reverse=True)
        _memo['pattern'] = re.compile(r'(?<![\w-])(' + '|'.join(re.escape(n) for n in names) + r')(?![\w])')
    return _memo['pattern']


ATTRIBUTION_CUE = re.compile(r'attribut|nexus|based in|linked to|connections? to|state[- ]sponsored|affiliated with'
                             r'|diplomatic', re.I)
TARGET_CUE = re.compile(r'target|against|victim|located|compromis|attack|intrusion|organi[sz]ations|entities'
                        r'|government|sectors|infrastructure|companies|residing', re.I)


def countries_in_text(text, *, targeting=False):
    """ISO codes of countries a passage names as places, skipping origin forms such as "Russia's".

    With targeting=True only sentences that describe targets and do not discuss attribution are read.
    """
    found = []
    if not isinstance(text, str):
        return found
    if targeting:
        for sentence in re.split(r'(?<=[.!?])\s+', text):
            if TARGET_CUE.search(sentence) and not ATTRIBUTION_CUE.search(sentence):
                found += [iso for iso in countries_in_text(sentence) if iso not in found]
        return found
    for match in _text_pattern().finditer(text):
        if ORIGIN_SUFFIX.match(text[match.end():match.end() + 14]):
            continue
        iso = iso_for_name(match.group(1))
        if iso and iso not in found:
            found.append(iso)
    return found


# ----------------------------------------------------------------------------- source parsing

def _clean(text, limit):
    if not isinstance(text, str):
        return None
    text = re.sub(r'\(Citation:[^)]*\)', '', text)
    text = re.sub(r'\[([^\]]+)\]\((?:https?://[^)]+)\)', r'\1', text)
    text = re.sub(r'<[^>]+>', '', text)
    text = re.sub(r'\s+', ' ', text).strip()
    if len(text) > limit:
        text = text[:limit].rsplit(' ', 1)[0].rstrip(',;:') + '…'
    return text or None


def _url(value):
    return value if intel.valid_url(value) and urlsplit(value).scheme == 'https' else None


def _day(value):
    if isinstance(value, str) and re.match(r'^[0-9]{4}-[0-9]{2}-[0-9]{2}', value):
        return value[:10]
    return None


def _attack_ref(obj):
    for ref in obj.get('external_references') or []:
        if ref.get('source_name') == 'mitre-attack':
            return ref.get('external_id'), _url(ref.get('url'))
    return None, None


def parse_attack(bundle):
    objects = bundle.get('objects') if isinstance(bundle, dict) else None
    if not isinstance(objects, list):
        raise ValueError('ATT&CK bundle has no objects')
    live = {o['id']: o for o in objects if isinstance(o, dict) and 'id' in o
            and not o.get('revoked') and not o.get('x_mitre_deprecated')}
    version = next((o.get('x_mitre_version') for o in objects if o.get('type') == 'x-mitre-collection'), None)
    groups, software = {}, {}
    for rel in objects:
        if rel.get('type') != 'relationship' or rel.get('revoked') or rel.get('x_mitre_deprecated'):
            continue
        source, target = live.get(rel.get('source_ref')), live.get(rel.get('target_ref'))
        if not source or not target or source.get('type') != 'campaign':
            continue
        if rel.get('relationship_type') == 'attributed-to' and target.get('type') == 'intrusion-set':
            ident, url = _attack_ref(target)
            groups.setdefault(source['id'], []).append({'name': target.get('name'), 'id': ident, 'url': url})
        elif rel.get('relationship_type') == 'uses' and target.get('type') in ('malware', 'tool'):
            software.setdefault(source['id'], []).append({'name': target.get('name'), 'type': target['type']})
    campaigns = []
    for obj in live.values():
        if obj.get('type') != 'campaign':
            continue
        ident, url = _attack_ref(obj)
        description = _clean(obj.get('description'), 900)
        campaigns.append({
            'id': ident, 'name': obj.get('name'), 'url': url, 'description': description,
            'first_seen': _day(obj.get('first_seen')), 'last_seen': _day(obj.get('last_seen')),
            'groups': sorted(groups.get(obj['id'], []), key=lambda g: g['name'] or ''),
            'software': sorted(software.get(obj['id'], []), key=lambda s: s['name'] or ''),
            'countries': list(dict.fromkeys(countries_in_text(obj.get('name')) + countries_in_text(
                _clean(obj.get('description'), 20000), targeting=True))),
        })
    if len(campaigns) < 10:
        raise ValueError('ATT&CK bundle contains too few campaigns')
    campaigns.sort(key=lambda c: (c['last_seen'] or '', c['id'] or ''), reverse=True)
    return {'version': version, 'campaigns': campaigns}


def parse_misp(galaxy):
    values = galaxy.get('values') if isinstance(galaxy, dict) else None
    if not isinstance(values, list):
        raise ValueError('MISP galaxy has no values')
    actors = []
    for value in values:
        meta = value.get('meta') or {}
        victims = [iso_for_name(name) for name in meta.get('cfr-suspected-victims') or []]
        victims = list(dict.fromkeys(v for v in victims if v))
        if not victims or not isinstance(value.get('value'), str):
            continue
        origin = meta.get('country') if isinstance(meta.get('country'), str) and ISO_RE.fullmatch(meta['country']) else None
        sponsor = meta.get('cfr-suspected-state-sponsor')
        refs = [u for u in (_url(r) for r in meta.get('refs') or []) if u]
        actors.append({
            'name': value['value'], 'uuid': value.get('uuid'),
            'synonyms': [s for s in meta.get('synonyms') or [] if isinstance(s, str)][:6],
            'origin': origin or iso_for_name(sponsor),
            'sponsor': sponsor if isinstance(sponsor, str) else None,
            'incident_type': meta.get('cfr-type-of-incident') if isinstance(meta.get('cfr-type-of-incident'), str) else None,
            'target_categories': [c for c in meta.get('cfr-target-category') or [] if isinstance(c, str)],
            'victims': victims, 'description': _clean(value.get('description'), 500), 'refs': refs[:4],
        })
    if len(actors) < 30:
        raise ValueError('MISP galaxy contains too few actors with victim countries')
    actors.sort(key=lambda a: a['name'].casefold())
    return {'version': galaxy.get('version'), 'actors': actors}


_NATIONAL_NAME = re.compile(
    r'\bnational\s+(?:csirt|cert|cirt|computer|cyber)|\bgovernment(?:al)?\s+(?:csirt|cert|cirt)|\bgov[- ]?cert\b'
    r'|\bncsc\b|\bnational\s+cyber\s*security\b|\bcyber\s+security\s+cent(?:re|er)\b', re.I)
_NATIONAL_TEXT = re.compile(
    r'\b(?:is|as|serves as|acts as)\s+(?:the\s+)?(?:\w+\s+){0,2}(?:national|government(?:al)?)\s+'
    r'(?:csirt|cert|cirt|computer|cyber|incident|point of contact)', re.I)


def national_role(team):
    """True when the team's own FIRST listing names a national or government CSIRT role."""
    name = ' '.join(str(team.get(k) or '') for k in ('team', 'team-full'))
    return bool(_NATIONAL_NAME.search(name) or _NATIONAL_TEXT.search(str(team.get('constituency-description') or '')))


def parse_first(payload):
    data = payload.get('data') if isinstance(payload, dict) else None
    if not isinstance(data, list):
        raise ValueError('FIRST response has no data')
    teams = []
    for team in data:
        country = team.get('country')
        if not isinstance(country, str) or not ISO_RE.fullmatch(country) or not isinstance(team.get('team'), str):
            continue
        websites = team.get('website') if isinstance(team.get('website'), list) else [team.get('website')]
        email = team.get('email') if isinstance(team.get('email'), str) and '@' in team['email'] else None
        teams.append({
            'iso': country, 'id': team.get('id'), 'team': team['team'], 'team_full': team.get('team-full'),
            'host': _clean(team.get('host'), 160), 'national': national_role(team),
            'type': team.get('team-type') or None, 'membership': team.get('membership'),
            'website': next((u for u in (_url(w) for w in websites) if u), None),
            'email': email, 'emergency_phone': _clean(team.get('phone-emergency'), 60),
            'constituency': _clean(team.get('constituency-description') or team.get('constituency'), 280),
            'directory_url': ('https://www.first.org/members/teams/' + team['id'])
            if isinstance(team.get('id'), str) and re.fullmatch(r'[a-z0-9_.-]+', team['id']) else None,
        })
    if len(teams) < 100:
        raise ValueError('FIRST directory returned too few teams')
    teams.sort(key=lambda t: (t['iso'], not t['national'], t['team'].casefold()))
    return {'total': payload.get('total'), 'teams': teams}


def parse_threatfox(payload):
    if not isinstance(payload, dict) or payload.get('query_status') not in ('ok', 'no_result'):
        raise ValueError('ThreatFox query failed')
    rows = payload.get('data') if isinstance(payload.get('data'), list) else []
    malware, tags = {}, {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = row.get('malware_printable')
        if isinstance(name, str) and name and name.lower() not in ('unknown', 'unknown malware'):
            malware[name] = malware.get(name, 0) + 1
        for tag in row.get('tags') or []:
            if isinstance(tag, str) and tag:
                tags[tag.lower()] = tags.get(tag.lower(), 0) + 1
    rank = lambda counts: [{'name': k, 'count': v} for k, v in sorted(counts.items(), key=lambda i: (-i[1], i[0]))[:12]]
    return {'iocs': len(rows), 'window_days': 7, 'malware': rank(malware), 'tags': rank(tags)}


PARSERS = {'attack': parse_attack, 'misp': parse_misp, 'first': parse_first, 'threatfox': parse_threatfox}


# ----------------------------------------------------------------------------- snapshot storage and refresh

def read_cache():
    path = cache_path()
    try:
        stat = path.stat()
    except FileNotFoundError:
        return {}
    key = (stat.st_mtime_ns, stat.st_size)
    if _memo.get('cache_key') != key:
        data = json.loads(path.read_text(encoding='utf-8'))
        _memo['cache'] = data if isinstance(data, dict) else {}
        _memo['cache_key'] = key
        _memo.pop('derived', None)
    return _memo['cache']


def write_cache(cache):
    path = cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile('w', encoding='utf-8', dir=path.parent, prefix=path.name + '.', suffix='.tmp',
                            delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(cache, stream, ensure_ascii=False, separators=(',', ':'))
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            stream.close()
            temporary.unlink(missing_ok=True)
            raise
    os.replace(temporary, path)


def configured(source):
    return source != 'threatfox' or bool(os.getenv('TC_ABUSECH_AUTH_KEY', '').strip())


def download(source):
    spec = SOURCES[source]
    headers = {'User-Agent': USER_AGENT, 'Accept': 'application/json'}
    body = None
    if source == 'threatfox':
        headers['Auth-Key'] = os.getenv('TC_ABUSECH_AUTH_KEY', '').strip()
        headers['Content-Type'] = 'application/json'
        body = json.dumps({'query': 'get_iocs', 'days': 7}).encode()
    request = Request(spec['url'], data=body, headers=headers, method='POST' if body else 'GET')

    def fetch():
        # intel.urlopen, so tests that block HTTP for the archive also block it here.
        with intel.urlopen(request, timeout=60) as response:
            data = response.read(MAX_DOWNLOAD + 1)
        if len(data) > MAX_DOWNLOAD:
            raise ValueError('Source download exceeds the size limit')
        return json.loads(data)

    return intel.retry_request(fetch, provider='threatmap-' + source, attempts=3, base_delay=2)


def is_due(entry, hours, now):
    if not entry or not entry.get('last_attempt'):
        return True
    try:
        last = datetime.fromisoformat(entry['last_attempt'])
    except ValueError:
        return True
    wait = hours if entry.get('status') == 'ok' else min(hours, 1)
    return last + timedelta(hours=wait) <= now


def refresh(sources=None, *, force=False):
    """Download due sources. Returns {source: status}. Failures keep the previous data."""
    results = {}
    with _lock:
        cache = dict(read_cache())
        now = utc_now()
        for source in sources or tuple(SOURCES):
            if not configured(source):
                results[source] = 'not_configured'
                continue
            entry = dict(cache.get(source) or {})
            if not force and not is_due(entry, SOURCES[source]['hours'], now):
                results[source] = 'fresh'
                continue
            entry['last_attempt'] = intel.now()
            try:
                entry['data'] = PARSERS[source](download(source))
                entry.update(status='ok', detail=None, last_success=entry['last_attempt'])
            except Exception as exc:
                if isinstance(exc, HTTPError) and exc.code in (401, 403) and source == 'threatfox':
                    detail = 'ThreatFox rejected the Auth-Key.'
                elif isinstance(exc, (ValueError, KeyError, TypeError)) and not isinstance(exc, json.JSONDecodeError):
                    detail = 'Source data failed validation. The previous snapshot is kept.'
                else:
                    detail = intel.source_error(exc)
                entry.update(status='failed', detail=detail)
            results[source] = entry['status']
            cache[source] = entry
            write_cache(cache)
    return results


def due_sources():
    cache, now = read_cache(), utc_now()
    return [s for s in SOURCES if configured(s) and is_due(cache.get(s), SOURCES[s]['hours'], now)]


def refresh_in_background():
    """Start one background refresh when a source is due. Never blocks a page request."""
    if os.getenv('TC_OFFLINE') == '1' or _refreshing.is_set() or not due_sources():
        return False
    _refreshing.set()

    def worker():
        try:
            refresh()
        except Exception as exc:  # The snapshot keeps its previous data; the status shows the failure.
            emit({'event': 'threatmap_refresh_failed', 'detail': intel.source_error(exc)})
        finally:
            _refreshing.clear()

    threading.Thread(target=worker, daemon=True, name='threatmap-refresh').start()
    return True


# ----------------------------------------------------------------------------- archive-backed views

def exploited_vulnerabilities(connection, today=None):
    since = ((today or date.today()) - timedelta(days=KEV_WINDOW_DAYS)).isoformat()
    rows = connection.execute(
        '''SELECT k.id, k.payload AS kev, e.payload AS epss FROM kev k LEFT JOIN epss e ON e.id=k.id
           WHERE json_extract(k.payload,'$.dateAdded')>=?''', (since,)).fetchall()
    items, cwes, ransomware = [], {}, 0
    for row in rows:
        kev = json.loads(row['kev'])
        epss = json.loads(row['epss']) if row['epss'] else None
        score = epss.get('score') if isinstance(epss, dict) and isinstance(epss.get('score'), (int, float)) else None
        known = kev.get('knownRansomwareCampaignUse') == 'Known'
        ransomware += known
        for cwe in kev.get('cwes') or []:
            if isinstance(cwe, str) and re.fullmatch(r'CWE-[0-9]+', cwe):
                cwes[cwe] = cwes.get(cwe, 0) + 1
        items.append({
            'cve': row['id'], 'vendor': kev.get('vendorProject'), 'product': kev.get('product'),
            'name': kev.get('vulnerabilityName'), 'date_added': kev.get('dateAdded'),
            'ransomware': known, 'epss': score,
            'epss_date': epss.get('date') if isinstance(epss, dict) else None,
        })
    items.sort(key=lambda i: (i['epss'] is not None, i['epss'] or 0, i['date_added'] or ''), reverse=True)
    weaknesses = [{'name': CWE_NAMES.get(c, c), 'cwe': c, 'count': n}
                  for c, n in sorted(cwes.items(), key=lambda i: (-i[1], i[0]))[:10]]
    return {'window_days': KEV_WINDOW_DAYS, 'since': since, 'added': len(items), 'ransomware_known': ransomware,
            'items': items[:10], 'weaknesses': weaknesses}


def archive_incidents(connection):
    """Published case files whose geography claims name a country, with attribution and response claims."""
    found = {}
    incidents = connection.execute(
        "SELECT id,slug,title,category,occurrence_start,editorial_summary FROM incidents WHERE status='published'"
    ).fetchall()
    for incident in incidents:
        claims = connection.execute(
            'SELECT id,kind,claim_text,verification_status FROM incident_claims WHERE incident_id=? '
            "AND kind IN ('geography','attribution','response','recovery') ORDER BY kind,id", (incident['id'],)
        ).fetchall()
        isos = []
        for claim in claims:
            if claim['kind'] == 'geography':
                isos += [iso for iso in countries_in_text(claim['claim_text']) if iso not in isos]
        if not isos:
            continue

        def claim_list(kinds):
            out = []
            for claim in claims:
                if claim['kind'] in kinds:
                    evidence = [dict(e) for e in connection.execute(
                        '''SELECT e.source_title AS title,e.canonical_url AS url,e.source_organization AS publisher
                           FROM incident_claim_evidence ce JOIN incident_evidence e ON e.id=ce.evidence_id
                           WHERE ce.claim_id=? ORDER BY e.source_title''',
                        (claim['id'],))]
                    out.append({'text': claim['claim_text'], 'status': claim['verification_status'],
                                'evidence': [e for e in evidence if _url(e.get('url'))][:3]})
            return out

        record = {'slug': incident['slug'], 'title': incident['title'], 'category': incident['category'],
                  'occurred': incident['occurrence_start'], 'summary': incident['editorial_summary'],
                  'geography': claim_list({'geography'}), 'attribution': claim_list({'attribution'}),
                  'response': claim_list({'response', 'recovery'})}
        for iso in isos:
            found.setdefault(iso, []).append(record)
    return found


def _derived(cache):
    """Country index built from the external snapshot; recomputed only when the snapshot file changes."""
    if 'derived' in _memo:
        return _memo['derived']
    attack = (cache.get('attack') or {}).get('data') or {}
    misp = (cache.get('misp') or {}).get('data') or {}
    first = (cache.get('first') or {}).get('data') or {}
    index = {}
    for campaign in attack.get('campaigns') or []:
        for iso in campaign.get('countries') or []:
            index.setdefault(iso, {}).setdefault('campaigns', []).append(campaign)
    for actor in misp.get('actors') or []:
        for iso in actor.get('victims') or []:
            index.setdefault(iso, {}).setdefault('groups', []).append(actor)
    for team in first.get('teams') or []:
        index.setdefault(team['iso'], {}).setdefault('teams', []).append(team)
    _memo['derived'] = index
    return index


def _malware(cache, today=None):
    threatfox = (cache.get('threatfox') or {}).get('data')
    if threatfox and threatfox.get('malware'):
        return {'source': 'threatfox', 'basis': 'IOC submissions per malware family, last 7 days',
                'items': threatfox['malware'][:10]}
    cutoff = ((today or date.today()) - timedelta(days=CAMPAIGN_WINDOW_DAYS)).isoformat()
    counts = {}
    for campaign in ((cache.get('attack') or {}).get('data') or {}).get('campaigns') or []:
        if (campaign.get('last_seen') or '') < cutoff:
            continue
        for item in campaign.get('software') or []:
            if item['type'] == 'malware' and item.get('name'):
                counts[item['name']] = counts.get(item['name'], 0) + 1
    return {'source': 'attack', 'basis': 'ATT&CK campaigns last seen in the past 24 months that used each malware family',
            'since': cutoff,
            'items': [{'name': k, 'count': v} for k, v in sorted(counts.items(), key=lambda i: (-i[1], i[0]))[:10]]}


def _version(value):
    return str(value) if isinstance(value, (str, int)) and not isinstance(value, bool) else None


def _source_status(cache):
    out = []
    for key, spec in SOURCES.items():
        entry = cache.get(key) or {}
        out.append({'id': key, 'name': spec['name'], 'url': spec['home'], 'terms': spec['terms'],
                    'configured': configured(key), 'status': entry.get('status') or ('pending' if configured(key) else 'not_configured'),
                    'detail': entry.get('detail'), 'last_attempt': entry.get('last_attempt'),
                    'last_success': entry.get('last_success'), 'refresh_hours': spec['hours'],
                    'version': _version((entry.get('data') or {}).get('version'))})
    return out


def overview(today=None):
    cache = read_cache()
    index = _derived(cache)
    with intel.connect() as connection:
        connection.execute('BEGIN')
        vulnerabilities = exploited_vulnerabilities(connection, today)
        incidents = archive_incidents(connection)
        kev_source = connection.execute("SELECT last_success FROM sources WHERE name='CISA KEV'").fetchone()
        epss_source = connection.execute("SELECT last_success FROM sources WHERE name='FIRST EPSS'").fetchone()
    names = countries()
    country_rows = []
    for iso in sorted(set(index) | set(incidents)):
        if iso not in names:
            continue
        entry = index.get(iso, {})
        groups, campaigns = len(entry.get('groups', [])), len(entry.get('campaigns', []))
        cases = len(incidents.get(iso, []))
        country_rows.append({'iso': iso, 'name': names[iso]['name'], 'groups': groups, 'campaigns': campaigns,
                             'incidents': cases, 'documented': groups + campaigns + cases,
                             'teams': len(entry.get('teams', [])),
                             'national_team': any(t['national'] for t in entry.get('teams', []))})
    threatfox = (cache.get('threatfox') or {}).get('data')
    labels = ({'source': 'threatfox', 'basis': 'ThreatFox IOC tags, last 7 days', 'items': threatfox['tags'][:10]}
              if threatfox and threatfox.get('tags') else
              {'source': 'kev', 'basis': f'Weakness types (CWE) of CVEs added to CISA KEV in the last {KEV_WINDOW_DAYS} days',
               'items': vulnerabilities['weaknesses']})
    return {
        'generated': intel.now(),
        'sources': _source_status(cache),
        'archive_sources': {'kev_last_success': kev_source[0] if kev_source else None,
                            'epss_last_success': epss_source[0] if epss_source else None},
        'vulnerabilities': {k: v for k, v in vulnerabilities.items() if k != 'weaknesses'},
        'malware': _malware(cache, today),
        'labels': labels,
        'countries': sorted(country_rows, key=lambda r: (-r['documented'], r['name'])),
    }


def country(iso):
    if not isinstance(iso, str) or not ISO_RE.fullmatch(iso) or iso not in countries():
        return None
    cache = read_cache()
    entry = _derived(cache).get(iso, {})
    with intel.connect() as connection:
        connection.execute('BEGIN')
        incidents = archive_incidents(connection).get(iso, [])
    names = countries()
    groups = [dict(actor, origin_name=names.get(actor['origin'], {}).get('name') if actor.get('origin') else None)
              for actor in entry.get('groups', [])]
    return {
        'iso': iso, 'name': names[iso]['name'],
        'incidents': incidents,
        'campaigns': entry.get('campaigns', []),
        'groups': sorted(groups, key=lambda a: a['name'].casefold()),
        'teams': entry.get('teams', []),
        'sources': _source_status(cache),
    }
