"""Private test origin. Fixtures and real snapshots use separate temporary databases."""
import os
import sqlite3
import sys
import tempfile
from pathlib import Path
from http.server import ThreadingHTTPServer
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import intelligence as intel
import incident_archive
import news_archive
from server import Handler
from test_intelligence import fixture


def main():
    mode,port=sys.argv[1:]
    sync_live_news=os.environ.get('TC_BROWSER_SYNC_NEWS')=='1'
    os.environ['TC_OFFLINE']='0' if sync_live_news else '1'
    with tempfile.TemporaryDirectory() as folder:
        original=intel.DB
        database=Path(folder)/'test.sqlite'
        with patch.dict(os.environ,{'TC_ENV':'test','TC_DB':str(database),
            'TC_BACKUP_DIR':str(Path(folder)/'backups'),
            'TC_OFFLINE':'0' if sync_live_news else '1','TC_ADMIN_TOKEN':''}):
            intel.DB=database
            if mode=='archive':
                if not original.is_file():raise SystemExit('Missing local archive for integration check')
                src=sqlite3.connect(original.as_uri()+'?mode=ro',uri=True)
                dest=sqlite3.connect(intel.DB)
                try: src.backup(dest)
                finally: src.close();dest.close()
            elif mode=='fixtures':
                with intel.connect() as db:
                    for n in range(30):
                        raw=fixture(f'CVE-2099-{4000+n}')
                        raw['cve']['descriptions'][0]['value']='Isolated browser test record '+str(n)
                        if n==0:
                            raw['cve']['descriptions'][0]['value']='<img src=x onerror=alert(1)>'
                            raw['cve']['metrics']={}
                        intel.save_cves(db,[intel.normalize(raw)])
                intel.state('NVD','ok','30 records processed',processed=30)
                intel.state('NVD','error','Provider connection failed. Check connectivity and retry.')
            else:raise SystemExit('Unknown mode')
            incident_archive.seed_reviewed_catalog()
            if mode=='archive':
                incident_archive.seed_phase4c_reviewed_catalog()
                if sync_live_news:
                    print(news_archive.sync_news(),flush=True)
            Handler.spa=True
            Handler.directory_root=ROOT/'apps/web/dist'
            with ThreadingHTTPServer(('127.0.0.1',int(port)),Handler) as server:
                server.serve_forever()


if __name__=='__main__':main()
