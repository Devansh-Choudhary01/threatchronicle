"""Synthetic fixtures only: these identifiers are not published as production data."""
import json,os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import intelligence as i

def fixture(id='CVE-2099-999999'):
    return {'cve':{'id':id,'published':'2099-01-01T00:00:00.000','lastModified':'2099-01-02T00:00:00.000','vulnStatus':'Analyzed','descriptions':[{'lang':'en','value':'Synthetic parser fixture only'}],'metrics':{'cvssMetricV31':[{'type':'Primary','source':'test','cvssData':{'version':'3.1','baseScore':9.8,'baseSeverity':'CRITICAL'}}]},'references':[{'url':'https://example.invalid/test'},{'url':'javascript:alert(1)'}]}}
class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        database=Path(self.tmp.name)/'test.sqlite'
        environment=patch.dict(os.environ,{'TC_ENV':'test','TC_DB':str(database),
            'TC_BACKUP_DIR':str(Path(self.tmp.name)/'backups'),'TC_OFFLINE':'1','TC_ADMIN_TOKEN':''})
        environment.start();self.addCleanup(environment.stop)
        self.p=patch.object(i,'DB',database);self.p.start();self.addCleanup(self.p.stop)
    def test_empty(self):self.assertEqual(i.overview()['stats']['indexed'],0);self.assertEqual(i.list_records()['items'],[])
    def test_normalize(self):
        r=i.normalize(fixture());self.assertEqual(r['score'],9.8);self.assertEqual(len(r['references']),1);self.assertEqual(r['severity'],'CRITICAL')
        self.assertEqual(r['source_url'],'https://nvd.nist.gov/vuln/detail/CVE-2099-999999')
        self.assertEqual(r['references'][0]['url'],'https://example.invalid/test')
    def test_unscored(self):
        r=fixture();r['cve'].pop('metrics');self.assertEqual(i.normalize(r)['severity'],'UNSCORED')
    def test_search_upsert(self):
        r=i.normalize(fixture())
        with i.connect() as c:i.save_cves(c,[r,r])
        self.assertEqual(i.list_records(q='fixture',severity='CRITICAL')['total'],1);self.assertEqual(i.list_records(q='%')['total'],0);self.assertEqual(i.list_records(known=True)['total'],0)
        self.assertIsNone(i.list_records(compact=True)['items'][0]['epss'])
    def test_kev_preserves_data_on_failure(self):
        data={'count':1,'vulnerabilities':[{'cveID':'CVE-2099-999999','dateAdded':'2099-01-01'}]}
        with patch.object(i,'get_json',return_value=data):self.assertEqual(i.sync_kev(),1)
        with patch.object(i,'get_json',side_effect=OSError('offline')):
            with self.assertRaises(OSError):i.sync_kev()
        self.assertEqual(i.overview()['stats']['kev_catalog'],1)
    def test_nvd_failure_preserves_existing_cve(self):
        record=i.normalize(fixture())
        with i.connect() as c:i.save_cves(c,[record])
        with patch.object(i,'nvd',side_effect=OSError('offline')):
            with self.assertRaises(OSError):i.sync_nvd(days=1)
        saved=i.local_detail(record['id'])
        self.assertEqual(saved['description'],record['description'])
        self.assertEqual(saved['source_url'],record['source_url'])
    def test_nvd_checkpoint(self):
        with patch.object(i,'nvd',return_value={'vulnerabilities':[fixture()],'totalResults':1}) as fetch:i.sync_nvd(1)
        self.assertIn('pubStartDate',fetch.call_args.args[0]);self.assertEqual(i.overview()['stats']['indexed'],1)
        with patch.object(i,'nvd',return_value={'vulnerabilities':[],'totalResults':0}) as fetch:i.sync_nvd(1)
        self.assertIn('lastModStartDate',fetch.call_args.args[0])
    def test_epss(self):
        with i.connect() as c:i.save_cves(c,[i.normalize(fixture())])
        with patch.object(i,'get_json',return_value={'data':[{'cve':'CVE-2099-999999','epss':'0.12','percentile':'0.9','date':'2099-01-01'}]}):i.enrich_epss(['CVE-2099-999999'])
        self.assertEqual(i.local_detail('CVE-2099-999999')['epss']['score'],.12)
        compact=i.list_records(compact=True)['items'][0]['epss']
        self.assertEqual(compact['score'],.12)
        self.assertEqual(compact['date'],'2099-01-01')
    def test_failed_sync_not_success(self):
        i.state('NVD','ok','prior','2026-01-01T00:00:00+00:00');i.state('NVD','error','offline');s=next(x for x in i.overview()['sources'] if x['name']=='NVD');self.assertEqual(s['status'],'error');self.assertIsNotNone(s['last_success']);self.assertEqual(s['cursor'],'2026-01-01T00:00:00+00:00')
if __name__=='__main__':unittest.main()
