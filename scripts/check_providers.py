"""Explicit live smoke test. All fetched records go to a temporary SQLite database."""
import sys
import tempfile
import os
from datetime import date
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import intelligence as intel
from history import import_range


def main():
    failures=[]
    with tempfile.TemporaryDirectory() as folder:
        database=Path(folder)/'providers.sqlite'
        intel.DB=database
        with patch.dict(os.environ,{'TC_ENV':'test','TC_DB':str(database),
            'TC_BACKUP_DIR':str(Path(folder)/'backups'),'TC_OFFLINE':'0'}):
            def lookup():
                record=intel.lookup('CVE-2021-44228')
                assert record and record['id']=='CVE-2021-44228' and record['description']
                return record['id']
            def backfill():
                day=date(2021,12,10)
                job=import_range(day,day)
                assert job['completed'] and job['processed']>0
                assert job==import_range(day,day)
                return job['processed']
            checks=[('CISA KEV',intel.sync_kev),('Historical NVD lookup',lookup),
                    ('FIRST EPSS',lambda:intel.enrich_epss(['CVE-2021-44228'])),('One-day NVD historical import',backfill)]
            for label,check in checks:
                try:
                    value=check()
                    if not value: raise ValueError('No records')
                    print(label,'OK',value,flush=True)
                except Exception as exc:
                    failures.append(label)
                    print(label,'UNVERIFIED',intel.source_error(exc),flush=True)
    return int(bool(failures))


if __name__=='__main__':
    raise SystemExit(main())
