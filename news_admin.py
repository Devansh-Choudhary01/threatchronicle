"""Local operator commands for metadata-only news retrieval."""
import argparse
import json
import sys

import news_archive
import intelligence as intel


def main(argv=None):
    parser = argparse.ArgumentParser(description='Retrieve public cybersecurity news-feed metadata.')
    commands = parser.add_subparsers(dest='command', required=True)
    sync = commands.add_parser('sync', help='Run one bounded retrieval pass.')
    sync.add_argument('--provider', choices=tuple(news_archive.PROVIDER_BY_ID))
    commands.add_parser('sources', help='Show configured provider status and terms.')
    args = parser.parse_args(argv)
    if args.command == 'sources':
        result = {'sources': news_archive.news_sources()}
        failed = False
    else:
        try:
            result = news_archive.sync_news(args.provider)
        except intel.SyncBusy as exc:
            print(intel.source_error(exc),file=sys.stderr)
            return 2
        failed = result['failed'] > 0
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
