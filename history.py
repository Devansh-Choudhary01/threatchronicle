"""Resumable NVD publication imports. Each page and its cursor commit together."""
import argparse
import json
from datetime import date, datetime, time, timedelta, timezone

import intelligence as intel

@intel.exclusive_sync
def import_range(start, end, report=print, *, max_pages=None):
    if start > end or end >= date.max:
        raise ValueError('Invalid inclusive date range')
    if max_pages is not None and (type(max_pages) is not int or max_pages < 1):
        raise ValueError('max_pages must be a positive integer')
    key = (start.isoformat(), end.isoformat())
    started=intel.now()
    with intel.connect() as db:
        db.execute('''INSERT OR IGNORE INTO imports
            (start,end,window,offset,processed,completed,updated,status)
            VALUES(?,?,?,0,0,0,?,'pending')''', (*key, key[0], started))
        job=db.execute('SELECT * FROM imports WHERE start=? AND end=?',key).fetchone()
        if job['completed']:
            return dict(job)
        db.execute("""UPDATE import_runs SET status='interrupted',finished=?,
            error='Previous process exited before reporting completion.'
            WHERE start=? AND end=? AND status='running'""",(started,*key))
        run_id=db.execute('''INSERT INTO import_runs(start,end,started,status)
            VALUES(?,?,?,'running')''',(*key,started)).lastrowid
        db.execute('''UPDATE imports SET status='running',attempts=attempts+1,
            last_error=NULL,last_attempt=?,updated=? WHERE start=? AND end=? AND completed=0''',
            (started,started,*key))
    pages=0
    try:
        while True:
            intel.check_stop()
            with intel.connect() as db:
                job = dict(db.execute('SELECT * FROM imports WHERE start=? AND end=?', key).fetchone())
            if job['completed']:
                with intel.connect() as db:
                    db.execute("UPDATE import_runs SET status='complete',finished=? WHERE id=?",(intel.now(),run_id))
                return job
            if max_pages is not None and pages>=max_pages:
                stopped=intel.now()
                with intel.connect() as db:
                    db.execute("UPDATE imports SET status='paused',updated=? WHERE start=? AND end=? AND completed=0",(stopped,*key))
                    db.execute("UPDATE import_runs SET status='paused',finished=? WHERE id=?",(stopped,run_id))
                    job=dict(db.execute('SELECT * FROM imports WHERE start=? AND end=?',key).fetchone())
                return job
            window = date.fromisoformat(job['window'])
            stop = min(window + timedelta(days=min(29,(end-window).days)), end)
            lower = datetime.combine(window,time.min,timezone.utc)
            upper = datetime.combine(stop,time(23,59,59,999000),timezone.utc)
            page = intel.nvd({'pubStartDate':lower.isoformat(timespec='milliseconds'),
                             'pubEndDate':upper.isoformat(timespec='milliseconds'),
                             'startIndex':job['offset'],'resultsPerPage':1000})
            rows,total = intel.nvd_page(page, job['offset'])
            records = [intel.normalize(row) for row in rows]
            offset = job['offset'] + len(rows)
            finished = offset >= total
            next_window = stop+timedelta(days=1) if finished else window
            complete=finished and stop==end
            updated_at=intel.now()
            with intel.connect() as db:
                updated = db.execute('''UPDATE imports SET window=?,offset=?,processed=processed+?,
                    completed=?,updated=?,status=?,last_error=?,last_success=COALESCE(?,last_success)
                    WHERE start=? AND end=? AND window=? AND offset=? AND completed=0''',
                    (str(next_window),0 if finished else offset,len(rows),int(complete),updated_at,
                     'complete' if complete else 'running',None,updated_at if complete else None,
                     *key,job['window'],job['offset']))
                if updated.rowcount:
                    intel.save_cves(db,records)
                    db.execute('UPDATE import_runs SET records=records+? WHERE id=?',(len(rows),run_id))
                    if complete:
                        db.execute("UPDATE import_runs SET status='complete',finished=? WHERE id=?",(updated_at,run_id))
            pages+=1
            report(f'NVD {window} through {stop} · page {pages} · {offset}/{total} records in window')
            if complete:
                with intel.connect() as db:
                    result=dict(db.execute('SELECT * FROM imports WHERE start=? AND end=?',key).fetchone())
                intel.state('NVD historical','ok',f'{result["processed"]} provider records processed for {key[0]} through {key[1]}',key[1],result['processed'])
                return result
    except KeyboardInterrupt:
        stopped=intel.now()
        detail='Historical import interrupted; rerun the same date range to resume.'
        with intel.connect() as db:
            db.execute("UPDATE imports SET status='interrupted',last_error=?,updated=? WHERE start=? AND end=? AND completed=0",(detail,stopped,*key))
            db.execute("UPDATE import_runs SET status='interrupted',finished=?,error=? WHERE id=?",(stopped,detail,run_id))
        intel.state('NVD historical','error',detail)
        raise
    except Exception as exc:
        stopped=intel.now()
        detail=intel.source_error(exc)
        with intel.connect() as db:
            db.execute("UPDATE imports SET status='failed',last_error=?,updated=? WHERE start=? AND end=? AND completed=0",(detail,stopped,*key))
            db.execute("UPDATE import_runs SET status='failed',finished=?,error=? WHERE id=?",(stopped,detail,run_id))
        intel.state('NVD historical','error',detail)
        raise


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--start',required=True,type=date.fromisoformat)
    parser.add_argument('--end',required=True,type=date.fromisoformat)
    parser.add_argument('--max-pages',type=int,help='Stop after this many API pages; rerun the same range to resume')
    args=parser.parse_args()
    try:
        result=import_range(args.start,args.end,max_pages=args.max_pages)
    except KeyboardInterrupt:
        parser.exit(130,'Cancelled. Rerun the same range to resume.\n')
    except Exception as exc:
        parser.exit(1,intel.source_error(exc)+' Check dates and rerun the same range to resume.\n')
    print(json.dumps(result,indent=2))


if __name__ == '__main__':
    main()
