"""Bounded archive queries for research interfaces. These use stored records only."""

import json
from datetime import date
from urllib.parse import parse_qs

import incident_archive as incidents
import intelligence as intel

KINDS = {'cve', 'incident', 'vendor', 'product'}
RELATIONS = {'documented_case_link', 'affected_product', 'listed_vendor', 'nvd_reference'}
HISTORY_FIELDS = {'publication': 'published', 'modification': 'modified'}


def query_params(query, keys):
    rows = parse_qs(query, keep_blank_values=True, strict_parsing=True, max_num_fields=len(keys))
    if set(rows) - keys or any(len(values) != 1 for values in rows.values()):
        raise ValueError('Invalid query fields')
    return {key: values[0] for key, values in rows.items()}


def number(value, maximum):
    if not value.isascii() or not value.isdecimal() or not 1 <= int(value) <= maximum:
        raise ValueError('Invalid pagination')
    return int(value)


def date_bound(value):
    day = date.fromisoformat(value)
    if day.isoformat() != value:
        raise ValueError('Use YYYY-MM-DD')
    return value


def node(kind, identifier, label=None):
    path = '/cve/' if kind == 'cve' else '/incidents/' if kind == 'incident' else ''
    return {'kind': kind, 'id': identifier, 'label': label or identifier,
            'path': path + identifier if path else None}


def product_node(vendor, product):
    return node('product', json.dumps([vendor, product], ensure_ascii=False, separators=(',', ':')),
                vendor + ' / ' + product)


def entity_search(query):
    p = query_params(query, {'kind', 'q', 'page', 'limit'})
    kind, term = p.get('kind', 'cve'), p.get('q', '').strip()
    if kind not in KINDS or len(term) > 100 or any(ord(c) < 32 for c in term):
        raise ValueError('Invalid entity search')
    page, limit = number(p.get('page', '1'), 100), number(p.get('limit', '12'), 30)
    end = [limit + 1, (page - 1) * limit]
    with intel.connect() as db:
        if kind == 'incident':
            search = '%' + term.replace('!', '!!').replace('_', '!_').replace('%', '!%') + '%'
            rows = db.execute("""SELECT slug,title FROM incidents WHERE status='published'
                AND title LIKE ? ESCAPE '!' ORDER BY occurrence_start DESC,slug LIMIT ? OFFSET ?""",
                              (search, *end))
            items = [node(kind, row[0], row[1]) for row in rows]
        elif kind == 'cve':
            term = term.upper()
            rows = db.execute('SELECT id FROM cves WHERE id>=? AND id<? ORDER BY id LIMIT ? OFFSET ?',
                              (term, term + '\U0010ffff', *end))
            items = [node(kind, row[0]) for row in rows]
        else:
            field = 'vendor' if kind == 'vendor' else 'product'
            fields = 'vendor' if kind == 'vendor' else 'product,vendor'
            term = term.lower()
            rows = db.execute(f'''SELECT DISTINCT {fields} FROM cve_products p
                WHERE {field}>=? AND {field}<? AND EXISTS(SELECT 1 FROM cves c WHERE c.id=p.id)
                ORDER BY {fields} LIMIT ? OFFSET ?''',
                              (term, term + '\U0010ffff', *end))
            items = [node(kind, row[0]) if kind == 'vendor' else product_node(row[1], row[0]) for row in rows]
    return {'items': items[:limit], 'has_more': len(items) > limit and page < 100, 'page': page}


def nvd_source(cve_id):
    return {'id': cve_id, 'source': 'NVD', 'title': cve_id,
            'url': 'https://nvd.nist.gov/vuln/detail/' + cve_id}


def edge(target, relation, sources, *, claim=None, status=None):
    return {'target': target, 'type': relation, 'sources': sources, 'claim': claim, 'status': status}


def case_edges(db, kind, identifier, limit, offset):
    match = 'i.slug=?' if kind == 'incident' else 'r.cve_id=?'
    rows = db.execute(f'''SELECT i.slug,i.title,r.cve_id,r.claim_id,c.claim_text,c.verification_status,
               EXISTS(SELECT 1 FROM cves v WHERE v.id=r.cve_id) AS indexed
        FROM incident_related_cves r JOIN incidents i ON i.id=r.incident_id
        JOIN incident_claims c ON c.id=r.claim_id AND c.incident_id=i.id
        WHERE i.status='published' AND {match} AND c.verification_status IN ('confirmed','reported')
          AND EXISTS(SELECT 1 FROM incident_claim_evidence l JOIN incident_evidence e ON e.id=l.evidence_id
                     WHERE l.claim_id=c.id AND e.incident_id=i.id AND e.verification_status!='disputed')
        ORDER BY i.slug,r.cve_id LIMIT ? OFFSET ?''', (identifier, limit, offset)).fetchall()
    for row in rows:
        sources = [dict(e) for e in db.execute('''SELECT e.id,e.source_organization AS source,
                   e.source_title AS title,e.canonical_url AS url
            FROM incident_claim_evidence l JOIN incident_evidence e ON e.id=l.evidence_id
            JOIN incident_claims c ON c.id=l.claim_id AND c.incident_id=e.incident_id
            WHERE l.claim_id=? AND e.verification_status!='disputed' ORDER BY e.id LIMIT 6''', (row['claim_id'],))]
        target = node('incident', row['slug'], row['title']) if kind == 'cve' else node('cve', row['cve_id'])
        if kind == 'incident' and not row['indexed']:
            target['path'] = None
        yield edge(target, 'documented_case_link', sources, claim=row['claim_text'], status=row['verification_status'])


def _graph_center(db, kind, identifier):
    if kind == 'incident':
        row = db.execute("SELECT title FROM incidents WHERE slug=? AND status='published'", (identifier,)).fetchone()
        return node(kind, identifier, row[0]) if row else None
    if kind == 'cve':
        if not intel.CVE_RE.fullmatch(identifier):
            raise ValueError('Invalid CVE ID')
        return node(kind, identifier) if db.execute('SELECT 1 FROM cves WHERE id=?', (identifier,)).fetchone() else None
    if kind == 'vendor':
        return node(kind, identifier) if db.execute('''SELECT 1 FROM cve_products p
            WHERE vendor=? AND EXISTS(SELECT 1 FROM cves c WHERE c.id=p.id) LIMIT 1''',
                                                   (identifier,)).fetchone() else None
    fields = json.loads(identifier)
    if (not isinstance(fields, list) or len(fields) != 2 or
            any(not isinstance(field, str) or not field for field in fields)):
        raise ValueError('Invalid product ID')
    return product_node(*fields) if db.execute('''SELECT 1 FROM cve_products p WHERE vendor=? AND product=?
        AND EXISTS(SELECT 1 FROM cves c WHERE c.id=p.id) LIMIT 1''',
                                              fields).fetchone() else None


def relationships(query):
    p = query_params(query, {'kind', 'id', 'type', 'page', 'limit'})
    kind, identifier = p.get('kind'), p.get('id', '')
    if kind not in KINDS or not 1 <= len(identifier) <= 300:
        raise ValueError('Invalid graph entity')
    relation = p.get('type') or ('documented_case_link' if kind == 'incident' else
                                'listed_vendor' if kind == 'vendor' else 'affected_product')
    if relation not in RELATIONS:
        raise ValueError('Invalid relationship type')
    page, size = number(p.get('page', '1'), 100), number(p.get('limit', '10'), 20)
    limit, offset = size + 1, (page - 1) * size
    with intel.connect() as db:
        db.execute('BEGIN')
        center = _graph_center(db, kind, identifier)
        if not center:
            return None
        items = []
        if relation == 'documented_case_link' and kind in {'incident', 'cve'}:
            items = list(case_edges(db, kind, identifier, limit, offset))
        elif kind == 'cve' and relation == 'affected_product':
            rows = db.execute('SELECT vendor,product FROM cve_products WHERE id=? ORDER BY vendor,product LIMIT ? OFFSET ?',
                              (identifier, limit, offset))
            items = [edge(product_node(*row), relation, [nvd_source(identifier)]) for row in rows]
        elif kind == 'cve' and relation == 'listed_vendor':
            rows = db.execute('SELECT DISTINCT vendor FROM cve_products WHERE id=? ORDER BY vendor LIMIT ? OFFSET ?',
                              (identifier, limit, offset))
            items = [edge(node('vendor', row[0]), relation, [nvd_source(identifier)]) for row in rows]
        elif kind == 'vendor' and relation == 'listed_vendor' or kind == 'product' and relation == 'affected_product':
            fields = 'vendor=?' if kind == 'vendor' else 'product=? AND vendor=?'
            values = (identifier,) if kind == 'vendor' else tuple(reversed(json.loads(identifier)))
            rows = db.execute(f'''SELECT DISTINCT id FROM cve_products p WHERE {fields}
                AND EXISTS(SELECT 1 FROM cves c WHERE c.id=p.id) ORDER BY id LIMIT ? OFFSET ?''',
                              (*values, limit, offset))
            items = [edge(node('cve', row[0]), relation, [nvd_source(row[0])]) for row in rows]
        elif kind == 'cve' and relation == 'nvd_reference':
            record = json.loads(db.execute('SELECT payload FROM cves WHERE id=?', (identifier,)).fetchone()[0])
            urls = sorted({ref['url'] for ref in record.get('references', []) if incidents.valid_evidence_url(ref.get('url'))})
            items = [edge(node('reference', url), relation, [nvd_source(identifier)]) for url in urls[offset:offset + limit]]
    return {'entity': center, 'items': items[:size], 'type': relation,
            'has_more': len(items) > size and page < 100, 'page': page}


def vulnerability_history(query):
    p = query_params(query, {'kind', 'start', 'end', 'page', 'limit'})
    kind = p.get('kind', 'publication')
    if kind not in HISTORY_FIELDS:
        raise ValueError('Invalid date basis')
    field = HISTORY_FIELDS[kind]
    start = date_bound(p['start']) if p.get('start') else '0001-01-01'
    end = date_bound(p['end']) if p.get('end') else '9999-12-31'
    if start > end:
        raise ValueError('Reversed date bounds')
    page, limit = number(p.get('page', '1'), 200), number(p.get('limit', '12'), 30)
    selected = (start, end + 'T24')
    with intel.connect() as db:
        db.execute('BEGIN')
        where = f'WHERE c.{field}>=? AND c.{field}<?'
        rows = db.execute(f'''SELECT id,{field} AS date,severity,substr(description,1,200) AS summary
            FROM cves c {where} ORDER BY {field} DESC,id LIMIT ? OFFSET ?''',
                          (*selected, limit + 1, (page - 1) * limit)).fetchall()
        annual = [dict(row) for row in db.execute(f'''SELECT substr(c.{field},1,4) AS year,
            COUNT(*) AS indexed,SUM(c.score IS NOT NULL) AS scored,
            SUM(e.id IS NOT NULL) AS epss,SUM(k.id IS NOT NULL) AS kev
            FROM cves c LEFT JOIN epss e ON e.id=c.id LEFT JOIN kev k ON k.id=c.id
            {where} GROUP BY 1 ORDER BY 1''', selected)]
        bounds = dict(db.execute(f'SELECT min({field}) AS earliest,max({field}) AS latest FROM cves').fetchone())
    return {'kind': kind, 'items': [dict(row) for row in rows[:limit]], 'by_year': annual,
            'coverage': bounds, 'page': page, 'has_more': len(rows) > limit and page < 200}


def milestones(query):
    p = query_params(query, {'start', 'end', 'page', 'limit'})
    start = date_bound(p['start']) if p.get('start') else '0001-01-01'
    end = date_bound(p['end']) if p.get('end') else '9999-12-31'
    if start > end:
        raise ValueError('Reversed date bounds')
    page, limit = number(p.get('page', '1'), 200), number(p.get('limit', '12'), 30)
    with intel.connect() as db:
        db.execute('BEGIN')
        rows = db.execute('''SELECT t.id,t.occurred_on,t.ended_on,t.date_precision,t.title,t.narrative,
                   i.slug,i.title AS case_title
            FROM incident_timeline_events t JOIN incidents i ON i.id=t.incident_id
            WHERE i.status='published' AND t.verification_status='confirmed'
            AND CASE length(t.occurred_on) WHEN 4 THEN t.occurred_on||'-01-01'
                WHEN 7 THEN t.occurred_on||'-01' ELSE t.occurred_on END <= ?
            AND CASE length(COALESCE(t.ended_on,t.occurred_on))
                WHEN 4 THEN COALESCE(t.ended_on,t.occurred_on)||'-12-31'
                WHEN 7 THEN COALESCE(t.ended_on,t.occurred_on)||'-31'
                ELSE COALESCE(t.ended_on,t.occurred_on) END >= ?
            AND EXISTS (SELECT 1 FROM incident_event_evidence l JOIN incident_evidence e ON e.id=l.evidence_id
                WHERE l.event_id=t.id AND e.incident_id=i.id AND e.verification_status='verified')
            ORDER BY t.occurred_on DESC,t.id LIMIT ? OFFSET ?''', (end, start, limit + 1, (page - 1) * limit)).fetchall()
        items = [dict(row) for row in rows[:limit]]
        for item in items:
            item['evidence'] = [dict(source) for source in db.execute('''SELECT e.id,e.source_organization AS source,
                        e.source_title AS title,e.canonical_url AS url FROM incident_event_evidence l
                JOIN incident_evidence e ON e.id=l.evidence_id
                JOIN incident_timeline_events t ON t.id=l.event_id AND t.incident_id=e.incident_id
                WHERE l.event_id=? AND e.verification_status='verified' ORDER BY e.id LIMIT 8''', (item['id'],))]
    return {'items': items, 'page': page, 'has_more': len(rows) > limit and page < 200}
