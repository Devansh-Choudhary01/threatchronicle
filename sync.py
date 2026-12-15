"""Run or inspect ThreatChronicle synchronization jobs."""
import argparse
import os
import signal
import sys
from datetime import date
from functools import partial
from pathlib import Path

from sync_runtime import emit, error_fields

try:
    import intelligence as intel
    import sync_manager as manager
except Exception as exc:
    if __name__ == '__main__':
        emit({'event': 'startup_failed', **error_fields(exc)})
    raise


def interval(value):
    job, separator, minutes = value.partition('=')
    if not separator or job not in manager.INTERVALS or len(minutes)>6 or not minutes.isascii() or not minutes.isdigit():
        raise argparse.ArgumentTypeError('Use JOB=MINUTES with a supported job')
    minutes = int(minutes)
    minimum = {'nvd': 120, 'kev': 60, 'epss': 1440, 'news': 30,
               'incidents': 60, 'history': 120}.get(job, 1)
    if minutes and not minimum <= minutes <= 525600:
        raise argparse.ArgumentTypeError(f'{job} requires 0 or {minimum}–525600 minutes')
    return job, minutes


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--days', type=int, default=7, choices=range(1,31), metavar='1-30')
    parser.add_argument('--epss-only', action='store_true', help='Legacy small-batch FIRST API enrichment')
    parser.add_argument('--limit', type=int, help='Cap legacy EPSS checks (default 100, maximum 500)')
    parser.add_argument('--log-file', type=Path, help='Append JSON events to this file instead of stdout')
    subcommands = parser.add_subparsers(dest='command')
    for command in ('run', 'due'):
        sub = subcommands.add_parser(command)
        sub.add_argument('--job', action='append', choices=tuple(manager.INTERVALS),
                         help='Select one job. Repeat to select more than one.')
        if command == 'due':
            sub.add_argument('--interval', type=interval, action='append', default=[], metavar='JOB=MINUTES')
        sub.add_argument('--initial-days', type=int, choices=range(1,31), default=7, metavar='1-30')
        sub.add_argument('--backup-keep', type=int, choices=range(1,101), default=7, metavar='1-100')
        sub.add_argument('--start', type=date.fromisoformat, help='Historical range start, inclusive')
        sub.add_argument('--end', type=date.fromisoformat, help='Historical range end, inclusive')
        sub.add_argument('--max-pages', type=int, choices=range(1,101), default=5, metavar='1-100')
        sub.add_argument('--incident-provider', action='append', choices=manager.INCIDENT_PROVIDERS,
                         help='Restrict incident discovery to listed providers. Repeat as needed.')
    subcommands.add_parser('status', help='Show the latest persistent job attempts and provider results')
    args = parser.parse_args(argv)
    if args.limit is not None and (not args.epss_only or not 0 <= args.limit <= 500):
        parser.error('--limit requires --epss-only and accepts 0–500')
    if args.epss_only and args.command:
        parser.error('--epss-only is a standalone legacy option')

    if args.log_file is not None:
        try:
            with args.log_file.open('a', encoding='utf-8') as stream:
                return execute(args, parser, partial(manager.emit, stream=stream))
        except OSError as exc:
            emit({'event': 'run_failed', 'detail': 'Could not write the synchronization log.',
                  **error_fields(exc)})
            return 1
    return execute(args, parser, manager.emit)


def execute(args, parser, report):
    try:
        intel.validate_runtime_configuration()
        if args.command == 'status':
            report({'event': 'status', 'jobs': manager.read_journal()})
            return 0
        if args.epss_only:
            with intel.sync_guard():
                manager.require_archive()
                if os.getenv('TC_OFFLINE') == '1':
                    report({'event': 'job_skipped', 'job': 'epss-api', 'detail': 'Offline mode'})
                    return 1
                result = intel.sync_epss(limit=100 if args.limit is None else args.limit)
                report({'event': 'job_finished', 'job': 'epss-api', 'status': 'ok', 'result': result})
                return 0
        options = manager.Options(days=args.days)
        jobs = manager.VULNERABILITY_JOBS
        if args.command:
            jobs = args.job or manager.DEFAULT_JOBS
            options.days = args.initial_days
            options.retention = args.backup_keep
            options.intervals.update(getattr(args, 'interval', ()))
            options.incident_providers = tuple(args.incident_provider or manager.INCIDENT_PROVIDERS)
            if 'history' in jobs:
                if not args.start or not args.end or args.start > args.end or args.end == date.max:
                    parser.error('history requires a valid inclusive --start and --end')
                if args.command == 'due' and not options.intervals['history']:
                    parser.error('scheduled history requires a positive --interval history=MINUTES')
                options.history_range = (args.start, args.end)
            elif args.start or args.end or options.intervals['history']:
                parser.error('Select --job history before configuring a historical import')
        results = manager.run_jobs(jobs, options, due=args.command == 'due', report=report)
        report({'event': 'run_finished', 'jobs': results})
        return int(any(status in ('failed', 'partial', 'skipped') for status in results.values()))
    except intel.SyncBusy:
        report({'event': 'busy'})
        return 0 if args.command == 'due' else 2
    except KeyboardInterrupt:
        report({'event': 'interrupted'})
        return 130
    except manager.ArchiveUnavailable:
        report({'event': 'run_failed', 'detail': f'Use an existing schema-v{intel.SCHEMA_VERSION} archive. See the migration procedure.'})
        return 1
    except Exception as exc:
        report({'event': 'run_failed', 'detail': intel.source_error(exc), **error_fields(exc)})
        return 1


def _terminate(_signal, _frame):
    raise KeyboardInterrupt()


def entrypoint():
    try:
        signal.signal(signal.SIGTERM, _terminate)
        return main()
    except SystemExit as exc:
        if exc.code and sys.stderr is None:
            emit({'event': 'arguments_invalid', 'exit_code': exc.code})
        return exc.code
    except Exception as exc:
        emit({'event': 'startup_failed', **error_fields(exc)})
        return 1


if __name__ == '__main__':
    raise SystemExit(entrypoint())
