"""Local operator CLI. Access is governed by the OS permissions on TC_DB."""
import argparse
import json
import sys
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path

import intelligence as intel
import incident_archive as archive
from incident_providers import CisaAdvisoryProvider, FeedProvider, FEEDS, discover
from sync_runtime import emit, error_fields


def review(db, candidate_id, note, payload=None):
    db.execute('BEGIN IMMEDIATE')
    row=db.execute('SELECT * FROM incident_candidates WHERE id=?',(candidate_id,)).fetchone()
    if not row or row['status']!='unreviewed':
        raise ValueError('Candidate is missing or already reviewed')
    if not note.strip() or len(note)>1000:raise ValueError('Provide a review note under 1000 characters')
    if payload is None:
        state='dismissed'
    else:
        if row['source_url'] not in {e['canonical_url'] for e in payload['evidence']}:
            raise ValueError('The investigation must cite the reviewed candidate source')
        draft=archive._save_draft(db,payload)
        note=draft['id']+' / '+note
        state='reviewed'
    db.execute('UPDATE incident_candidates SET status=?,review_note=? WHERE id=?',(state,note,candidate_id))
    return {'candidate':candidate_id,'status':state,'note':note}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    subs=p.add_subparsers(dest='command',required=True)
    run=subs.add_parser('discover')
    run.add_argument('--provider',choices=['CISA',*FEEDS])
    subs.add_parser('seed-phase4c',help='Load the source-reviewed Phase 4C historical investigations.')
    schedule=subs.add_parser('schedule',help='Run discovery periodically on this machine')
    schedule.add_argument('--hours',type=int,choices=range(1,169),default=6,metavar='1-168')
    listing=subs.add_parser('candidates')
    listing.add_argument('--status',choices=['unreviewed','reviewed','dismissed'],default='unreviewed')
    listing.add_argument('--after',type=int,default=0)
    subs.add_parser('runs')
    inspect=subs.add_parser('inspect')
    inspect.add_argument('id',type=int)
    for name in ['dismiss','draft']:
        sub=subs.add_parser(name)
        sub.add_argument('id',type=int)
        sub.add_argument('--note',required=True)
        if name=='draft':sub.add_argument('file',type=Path)
    subs.add_parser('update').add_argument('file',type=Path)
    subs.add_parser('publish').add_argument('slug')
    subs.add_parser('revisions').add_argument('slug')
    args=p.parse_args()
    if args.command=='discover':
        return discover_sources([args.provider] if args.provider else ['CISA',*FEEDS])
    if args.command=='seed-phase4c':
        result=archive.seed_phase4c_reviewed_catalog()
        print(json.dumps(result,indent=2,ensure_ascii=True))
        return 0
    if args.command=='schedule':
        try:
            while True:
                with intel.connect() as db:
                    attempts=dict(db.execute('SELECT provider,max(started_at) FROM incident_provider_runs GROUP BY provider'))
                now=datetime.now(timezone.utc)
                due={name:datetime.fromisoformat(attempts[name])+timedelta(hours=args.hours) if name in attempts else now
                     for name in ['CISA',*FEEDS]}
                ready=[name for name,when in due.items() if when<=now]
                if ready:
                    if discover_sources(ready)==2:time.sleep(60)
                else:time.sleep(min(300,(min(due.values())-now).total_seconds()))
        except KeyboardInterrupt:return 0
    if args.command=='publish':
        result=archive.publish_incident(args.slug)
        if not result:raise ValueError('Unknown draft')
    elif args.command=='revisions':result=archive.revision_history(args.slug)
    elif args.command=='update':result=archive.save_draft(json.loads(args.file.read_text(encoding='utf8')))
    else:
        with intel.connect() as db:
            if args.command=='runs':
                result=[dict(row) for row in db.execute('SELECT * FROM incident_provider_runs ORDER BY id DESC LIMIT 100')]
            elif args.command=='candidates':
                result=[classify(row) for row in db.execute('SELECT * FROM incident_candidates WHERE status=? AND id>? ORDER BY id LIMIT 100',(args.status,args.after))]
            elif args.command=='inspect':
                row=db.execute('SELECT * FROM incident_candidates WHERE id=?',(args.id,)).fetchone()
                if not row:raise ValueError('Unknown candidate')
                result=classify(row)
            else:
                result=review(db,args.id,args.note,json.loads(args.file.read_text(encoding='utf8')) if args.command=='draft' else None)
    print(json.dumps(result,indent=2,ensure_ascii=True))
    return 0


def discover_sources(names):
    try:
        with intel.sync_guard():
            failed=False
            for name in names:
                try:
                    result = discover(CisaAdvisoryProvider() if name=='CISA' else FeedProvider(name))
                except Exception as exc:
                    failed=True
                    if sys.stdout is None:
                        emit({'event': 'incident_provider_finished', 'provider': name, 'status': 'failed',
                              'detail': intel.source_error(exc), **error_fields(exc)})
                    else:
                        print(name,intel.source_error(exc),flush=True)
                else:
                    if sys.stdout is None:
                        emit({'event': 'incident_provider_finished', **result})
                    else:
                        print(json.dumps(result),flush=True)
            return int(failed)
    except intel.SyncBusy as exc:
        if sys.stdout is None:
            emit({'event': 'busy'})
        else:
            print(intel.source_error(exc),flush=True)
        return 2


def classify(row):
    title=row['source_title'].casefold()
    kind='incident lead' if any(word in title for word in ('incident','breach','campaign','data theft')) else 'advisory'
    return {**dict(row),'triage':kind}


def entrypoint():
    try:
        return main()
    except SystemExit as exc:
        if exc.code and sys.stderr is None:
            emit({'event': 'incident_arguments_invalid', 'exit_code': exc.code})
        return exc.code
    except Exception as exc:
        if sys.stderr is None:
            emit({'event': 'incident_admin_failed', 'detail': intel.source_error(exc), **error_fields(exc)})
            return 1
        if isinstance(exc, (ValueError, OSError, KeyError)):
            raise SystemExit(str(exc)) from None
        raise


if __name__=='__main__':
    raise SystemExit(entrypoint())
