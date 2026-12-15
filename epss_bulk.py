"""FIRST's daily EPSS snapshot, joined to the local CVE index."""
import csv
import gzip
import io
import json
import re
from datetime import date, datetime, timezone
from urllib.request import Request, urlopen

import intelligence as intel

URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz'
MAX_COMPRESSED_BYTES = 32 * 1024 * 1024
MAX_ROWS = 1_000_000
MAX_LINE = 512


def download():
    request = Request(URL, headers={'User-Agent': 'ThreatChronicle/0.1', 'Accept': 'application/gzip'})
    with urlopen(request, timeout=25) as response:
        body = response.read(MAX_COMPRESSED_BYTES + 1)
    if len(body) > MAX_COMPRESSED_BYTES:
        raise ValueError('EPSS snapshot exceeds download limit')
    return body


def parse(body, indexed):
    scores = {}
    with gzip.GzipFile(fileobj=io.BytesIO(body)) as compressed, io.TextIOWrapper(compressed, encoding='utf-8-sig') as source:
        metadata = source.readline(MAX_LINE + 1)
        stamp = re.search(r'(?:^#|[,\s])score_date:(\d{4}-\d{2}-\d{2})(?=[T,\s]|$)',metadata)
        if not metadata.startswith('#model_version:') or not stamp or len(metadata)>MAX_LINE:
            raise ValueError('EPSS snapshot is missing its score date')
        score_date = date.fromisoformat(stamp[1])
        if score_date > datetime.now(timezone.utc).date():
            raise ValueError('EPSS snapshot has a future score date')
        if source.readline(MAX_LINE + 1).strip() != 'cve,epss,percentile':
            raise ValueError('Unexpected EPSS snapshot columns')
        count = 0
        while line := source.readline(MAX_LINE + 1):
            count += 1
            if len(line) > MAX_LINE or count > MAX_ROWS:
                raise ValueError('EPSS snapshot exceeds parsing limits')
            if count % 4096 == 0:
                intel.check_stop()
            identifier, score, percentile = next(csv.reader([line], strict=True))
            score, percentile = float(score), float(percentile)
            if not intel.CVE_RE.fullmatch(identifier) or not (0 <= score <= 1 and 0 <= percentile <= 1):
                raise ValueError('Invalid EPSS snapshot row')
            if identifier in indexed:
                if identifier in scores:
                    raise ValueError('Duplicate indexed CVE in EPSS snapshot')
                scores[identifier] = {'score': score, 'percentile': percentile, 'date': score_date.isoformat()}
    if not count:
        raise ValueError('Empty EPSS snapshot')
    return score_date.isoformat(), scores


@intel.exclusive_sync
def sync_bulk():
    with intel.connect() as db:
        indexed = {row[0] for row in db.execute('SELECT id FROM cves')}
        prior = db.execute("SELECT cursor FROM sources WHERE name='FIRST EPSS'").fetchone()
    body = intel.retry_request(download, provider='epss-bulk', attempts=3)
    score_date, scores = parse(body, indexed)
    if prior and prior[0] and score_date < prior[0]:
        raise ValueError('EPSS snapshot predates the last accepted score date')
    intel.check_stop()
    checked = intel.now()
    with intel.connect() as db:
        intel.save_epss_scores(db, scores.items(), checked)
        intel.save_epss_checks(db, indexed, checked)
        intel.record_source(db, 'FIRST EPSS', 'ok',
                            f'{len(scores)} scores matched {len(indexed)} indexed CVEs from the daily CSV ({score_date})',
                            score_date, len(scores))
    return {'score_date': score_date, 'checked': len(indexed), 'scored': len(scores),
            'without_score_in_snapshot': len(indexed) - len(scores)}
