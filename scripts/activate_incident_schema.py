"""Back up, rehearse and optionally activate the existing Phase 4A migration."""
import argparse
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
from contextlib import closing
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import intelligence as intel


def snapshot(path):
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('BEGIN')
        if db.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or db.execute('PRAGMA foreign_key_check').fetchone():
            raise RuntimeError('Integrity failure')
        counts=intel._table_counts(db)
        hashes={}
        for table in ('cves','epss','kev','epss_checks'):
            digest=hashlib.sha256()
            for row in db.execute('SELECT * FROM '+table+' ORDER BY id'):
                digest.update(json.dumps(row,ensure_ascii=True).encode()+b'\n')
            hashes[table]=digest.hexdigest()
        return db.execute('pragma user_version').fetchone()[0],counts,hashes


def verify(before,after):
    if after[0]!=4 or before[2]!=after[2] or any(after[1].get(k)!=v for k,v in before[1].items()):
        raise RuntimeError('Pre-existing records or counts changed')
    if 'incidents' not in after[1]:raise RuntimeError('Missing archive tables')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply',action='store_true')
    args=parser.parse_args()
    intel.validate_runtime_configuration()
    source=intel.DB.resolve()
    before=snapshot(source)
    if before[0]!=3:raise SystemExit('Requires an existing Phase 4A schema v3 baseline')
    with closing(sqlite3.connect(source)) as db:
        db.execute('BEGIN IMMEDIATE')
        backup=intel.create_verified_migration_backup(db,3)
    copy=Path(backup['backup_path'])
    if snapshot(copy)!=before:raise RuntimeError('Backup content mismatch')
    print('Verified backup',copy)
    with tempfile.TemporaryDirectory() as folder:
        rehearsal=Path(folder)/'rehearsal.sqlite3'
        intel._copy_database(copy,rehearsal)
        import subprocess
        env={**os.environ,'TC_ENV':'test','TC_DB':str(rehearsal),'TC_BACKUP_DIR':folder}
        subprocess.run([sys.executable,'-c','import intelligence as i; i.connect().close()'],cwd=intel.ROOT,env=env,check=True)
        verify(before,snapshot(rehearsal))
    print('Rehearsal passed; existing record digests matched')
    if args.apply:
        if snapshot(source)!=before:raise RuntimeError('Baseline changed since rehearsal')
        intel.connect().close()
        after=snapshot(source)
        verify(before,after)
        print('Activated',source,after)


if __name__=='__main__':main()
