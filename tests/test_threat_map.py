"""Threat map snapshot, parsers and archive views. Synthetic data in temporary storage only."""
import io
import json
import os
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

import intelligence as intel
import sync_manager as manager
import threat_map as tm


def campaign(n, description, name=None, last_seen='2026-06-01T00:00:00.000Z', **extra):
    return {'type': 'campaign', 'id': f'campaign--{n}', 'name': name or f'Synthetic campaign {n}',
            'description': description, 'first_seen': '2026-01-01T00:00:00.000Z', 'last_seen': last_seen,
            'external_references': [{'source_name': 'mitre-attack', 'external_id': f'C9{n:03d}',
                                     'url': f'https://attack.mitre.org/campaigns/C9{n:03d}'}], **extra}


def attack_bundle():
    objects = [{'type': 'x-mitre-collection', 'id': 'x-mitre-collection--1', 'x_mitre_version': '99.0'},
               campaign(0, "Targeted government entities in Japan and Germany. Russia's service was blamed. "
                           'The activity was attributed to actors based in China.'),
               campaign(1, 'Synthetic text with no places.', revoked=True),
               {'type': 'intrusion-set', 'id': 'intrusion-set--1', 'name': 'Synthetic Group',
                'external_references': [{'source_name': 'mitre-attack', 'external_id': 'G9999',
                                         'url': 'https://attack.mitre.org/groups/G9999'}]},
               {'type': 'malware', 'id': 'malware--1', 'name': 'SynthWiper'},
               {'type': 'relationship', 'id': 'relationship--1', 'relationship_type': 'attributed-to',
                'source_ref': 'campaign--0', 'target_ref': 'intrusion-set--1'},
               {'type': 'relationship', 'id': 'relationship--2', 'relationship_type': 'uses',
                'source_ref': 'campaign--0', 'target_ref': 'malware--1'}]
    objects += [campaign(n, 'Synthetic filler campaign.', last_seen='2020-01-01T00:00:00.000Z') for n in range(2, 12)]
    return {'type': 'bundle', 'objects': objects}


def misp_galaxy():
    values = [{'value': f'Synthetic Actor {n}', 'uuid': f'uuid-{n}', 'description': 'Synthetic actor.',
               'meta': {'cfr-suspected-victims': ['United States', 'Atlantis', 'South Korea'],
                        'cfr-suspected-state-sponsor': 'Russia', 'cfr-type-of-incident': 'Espionage',
                        'refs': ['https://example.org/report', 'javascript:alert(1)']}} for n in range(30)]
    values.append({'value': 'No victims', 'meta': {}})
    return {'version': 7, 'values': values}


def first_directory():
    teams = [{'id': f'team_{n}', 'team': f'Synthetic CSIRT {n}', 'team-full': f'Synthetic Company CSIRT {n}',
              'country': 'DE', 'website': ['javascript:alert(1)']} for n in range(100)]
    teams.append({'id': 'nat_cert', 'team': 'SYN-CERT', 'team-full': 'Synthetic National CERT', 'country': 'JP',
                  'website': ['https://cert.example.org'], 'email': 'info@cert.example.org',
                  'phone-emergency': '+00 000', 'constituency-description': 'Whole country.'})
    teams.append({'id': 'desc', 'team': 'DESC', 'team-full': 'Desc team', 'country': 'JP',
                  'constituency-description': 'It is the Japanese national CSIRT for everyone.'})
    teams.append({'id': 'bad', 'team': 'Bad', 'country': 'not-a-code'})
    return {'total': 103, 'data': teams}


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class ThreatMapTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.database = self.root / 'threat-map-test.sqlite3'
        self.enterContext(patch.dict(os.environ, {'TC_ENV': 'test', 'TC_DB': str(self.database), 'TC_OFFLINE': '0',
                                                  'TC_ABUSECH_AUTH_KEY': ''}))
        self.enterContext(patch.object(intel, 'DB', self.database))
        self.enterContext(patch.object(intel, 'urlopen', side_effect=AssertionError('Unexpected HTTP request')))
        self.enterContext(patch.object(intel, 'wait', lambda seconds: None))
        for key in ('cache', 'cache_key', 'derived'):
            tm._memo.pop(key, None)
        with intel.connect():
            pass

    def serve(self, payloads):
        def opener(request, timeout):
            for fragment, payload in payloads.items():
                if fragment in request.full_url:
                    if isinstance(payload, Exception):
                        raise payload
                    return Response(json.dumps(payload).encode())
            raise AssertionError('Unexpected URL ' + request.full_url)
        return patch.object(intel, 'urlopen', side_effect=opener)

    def test_country_text_matching_skips_origin_forms_and_attribution(self):
        self.assertEqual(tm.countries_in_text("Russia's SVR and China-nexus actors hit the U.S."), ['US'])
        self.assertEqual(tm.countries_in_text('Victims in Japan. The group is linked to Iran.', targeting=True), ['JP'])
        self.assertEqual(tm.countries_in_text('Attacks on Georgia and Jordan were reported.'), [])
        self.assertEqual(tm.iso_for_name('south korea'), 'KR')

    def test_parse_attack_keeps_cited_relationships_and_rejects_small_bundles(self):
        result = tm.parse_attack(attack_bundle())
        self.assertEqual(result['version'], '99.0')
        self.assertEqual(len(result['campaigns']), 11)
        first = next(c for c in result['campaigns'] if c['id'] == 'C9000')
        self.assertEqual(first['countries'], ['JP', 'DE'])
        self.assertEqual(first['groups'], [{'name': 'Synthetic Group', 'id': 'G9999', 'url': 'https://attack.mitre.org/groups/G9999'}])
        self.assertEqual(first['software'], [{'name': 'SynthWiper', 'type': 'malware'}])
        bundle = attack_bundle()
        bundle['objects'] = bundle['objects'][:5]
        with self.assertRaises(ValueError):
            tm.parse_attack(bundle)

    def test_parse_misp_and_first(self):
        actors = tm.parse_misp(misp_galaxy())['actors']
        self.assertEqual(len(actors), 30)
        self.assertEqual(actors[0]['victims'], ['US', 'KR'])
        self.assertEqual(actors[0]['origin'], 'RU')
        self.assertEqual(actors[0]['refs'], ['https://example.org/report'])
        teams = tm.parse_first(first_directory())['teams']
        self.assertEqual(len(teams), 102)
        japan = [t for t in teams if t['iso'] == 'JP']
        self.assertTrue(all(t['national'] for t in japan))
        self.assertEqual(japan[0]['website'] if japan[0]['team'] == 'SYN-CERT' else japan[1]['website'], 'https://cert.example.org')
        self.assertFalse(any(t['national'] or t['website'] for t in teams if t['iso'] == 'DE'))

    def test_refresh_keeps_last_good_snapshot_and_skips_unconfigured_threatfox(self):
        good = {'enterprise-attack': attack_bundle(), 'misp-galaxy': misp_galaxy(), 'api.first.org': first_directory()}
        with self.serve(good):
            self.assertEqual(tm.refresh(), {'attack': 'ok', 'misp': 'ok', 'first': 'ok', 'threatfox': 'not_configured'})
        with self.serve({'enterprise-attack': {'objects': []}, 'misp-galaxy': HTTPError('u', 503, 'down', {}, None),
                         'api.first.org': first_directory()}):
            result = tm.refresh(force=True)
        self.assertEqual(result['attack'], 'failed')
        self.assertEqual(result['misp'], 'failed')
        cache = tm.read_cache()
        self.assertEqual(len(cache['attack']['data']['campaigns']), 11)
        self.assertEqual(cache['attack']['detail'], 'Source data failed validation. The previous snapshot is kept.')
        self.assertEqual(len(cache['misp']['data']['actors']), 30)
        self.assertTrue(cache['misp']['last_success'])
        with self.serve({}):
            self.assertEqual(set(tm.refresh().values()), {'fresh', 'not_configured'})

    def test_threatfox_uses_auth_key_and_ranks_families(self):
        seen = {}

        def opener(request, timeout):
            seen['key'] = request.get_header('Auth-key')
            seen['body'] = json.loads(request.data)
            return Response(json.dumps({'query_status': 'ok', 'data': [
                {'malware_printable': 'SynthBot', 'tags': ['Botnet', 'c2']},
                {'malware_printable': 'SynthBot', 'tags': ['botnet']},
                {'malware_printable': 'Unknown malware', 'tags': None}]}).encode())

        with patch.dict(os.environ, {'TC_ABUSECH_AUTH_KEY': 'synthetic-key'}), \
                patch.object(intel, 'urlopen', side_effect=opener):
            self.assertEqual(tm.refresh(['threatfox']), {'threatfox': 'ok'})
            overview = tm.overview()
        self.assertEqual(seen, {'key': 'synthetic-key', 'body': {'query': 'get_iocs', 'days': 7}})
        self.assertEqual(overview['malware']['source'], 'threatfox')
        self.assertEqual(overview['malware']['items'], [{'name': 'SynthBot', 'count': 2}])
        self.assertEqual(overview['labels']['items'][0], {'name': 'botnet', 'count': 2})

    def test_overview_ranks_recent_kev_by_epss_and_counts_documented_countries(self):
        today = date(2026, 12, 18)
        with intel.connect() as c:
            for cve, added, score, cwes in (('CVE-2099-0001', '2026-12-01', 0.2, ['CWE-78']),
                                            ('CVE-2099-0002', '2026-11-01', 0.9, ['CWE-78', 'CWE-22']),
                                            ('CVE-2099-0003', '2026-12-10', None, []),
                                            ('CVE-2099-0004', '2025-01-01', 0.99, ['CWE-79'])):
                c.execute('INSERT INTO kev VALUES(?,?)', (cve, json.dumps({
                    'cveID': cve, 'dateAdded': added, 'vendorProject': 'Synthetic', 'product': 'Fixture', 'cwes': cwes,
                    'knownRansomwareCampaignUse': 'Known' if cve.endswith('1') else 'Unknown'})))
                if score is not None:
                    c.execute('INSERT INTO epss VALUES(?,?,?)', (cve, json.dumps({'score': score, 'date': '2026-12-17'}), intel.now()))
            now = intel.now()
            c.execute('''INSERT INTO incidents(id,slug,title,category,date_precision,editorial_summary,narrative,
                         verification_status,status,created_at,updated_at) VALUES('i1','synthetic-case','Synthetic case',
                         'Ransomware','unknown','Synthetic summary.','Synthetic narrative.','reviewed','published',?,?)''',
                      (now, now))
            c.execute('''INSERT INTO incident_evidence(id,incident_id,source_organization,source_title,canonical_url,
                         retrieved_at,locator,verification_status) VALUES('e1','i1','Synthetic agency','Synthetic advisory',
                         'https://example.org/advisory',?,'page 1','verified')''', (now,))
            for claim_id, kind, text in (('c1', 'geography', 'The affected company is in Japan.'),
                                         ('c2', 'response', 'The agency issued an advisory.')):
                c.execute("INSERT INTO incident_claims(id,incident_id,kind,claim_text,verification_status) VALUES(?,?,?,?,'confirmed')",
                          (claim_id, 'i1', kind, text))
                c.execute("INSERT INTO incident_claim_evidence VALUES(?,'e1')", (claim_id,))
        with self.serve({'enterprise-attack': attack_bundle(), 'misp-galaxy': misp_galaxy(), 'api.first.org': first_directory()}):
            tm.refresh()
        overview = tm.overview(today)
        vulns = overview['vulnerabilities']
        self.assertEqual((vulns['added'], vulns['ransomware_known']), (3, 1))
        self.assertEqual([v['cve'] for v in vulns['items']], ['CVE-2099-0002', 'CVE-2099-0001', 'CVE-2099-0003'])
        self.assertIsNone(vulns['items'][2]['epss'])
        self.assertEqual(overview['labels']['items'][0], {'name': 'OS command injection', 'cwe': 'CWE-78', 'count': 2})
        self.assertEqual(overview['malware']['items'], [{'name': 'SynthWiper', 'count': 1}])
        rows = {r['iso']: r for r in overview['countries']}
        self.assertEqual((rows['JP']['incidents'], rows['JP']['campaigns'], rows['JP']['groups']), (1, 1, 0))
        self.assertTrue(rows['JP']['national_team'])
        self.assertEqual(rows['US']['groups'], 30)
        japan = tm.country('JP')
        self.assertEqual(japan['incidents'][0]['response'][0]['evidence'][0]['url'], 'https://example.org/advisory')
        self.assertEqual(japan['incidents'][0]['attribution'], [])
        self.assertEqual(japan['campaigns'][0]['groups'][0]['name'], 'Synthetic Group')
        self.assertEqual(tm.country('US')['groups'][0]['origin_name'], 'Russia')
        for invalid in ('ZZ', 'us', 'USA', '../x'):
            self.assertIsNone(tm.country(invalid))

    def test_background_refresh_is_disabled_offline(self):
        with patch.dict(os.environ, {'TC_OFFLINE': '1'}):
            self.assertFalse(tm.refresh_in_background())

    def test_sync_manager_job_reports_each_source(self):
        events = []
        with patch.object(tm, 'refresh', return_value={'attack': 'ok', 'misp': 'failed', 'first': 'fresh',
                                                        'threatfox': 'not_configured'}):
            self.assertEqual(manager.run_jobs(('threatmap',), report=events.append), {'threatmap': 'partial'})
        finished = [e for e in events if e['event'] == 'job_finished'][0]
        self.assertEqual([p['status'] for p in finished['providers']], ['ok', 'failed', 'skipped', 'skipped'])
        self.assertIn('threatmap', manager.DEFAULT_JOBS)


if __name__ == '__main__':
    unittest.main()
