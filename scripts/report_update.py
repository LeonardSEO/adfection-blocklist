"""Write the GitHub Actions summary and flag an incomplete run after publication."""
import argparse
import os
from pathlib import Path

from research import read_json


def render_report(report):
    official = report['confirmed_sources']
    research_partial = report['status'] != 'completed'
    sources_partial = any(row['status'] != 'completed' for row in official['sources'].values())
    provider_status = report.get('providers', {}).get('status', 'unavailable')
    partial = research_partial or sources_partial or provider_status == 'partial'
    lines = [
        f"## {'Partial update' if partial else 'Update complete'}",
        '',
        f"- Confirmed domains added to the blocklist: {official['added']}",
        f"- Confirmed domains removed from the blocklist: {official['removed']}",
        f"- Independent research: {report['status']} "
        f"({len(report['completed_queries'])} queries completed, {report['pending_tasks']} pending tasks)",
        f"- Shared provider collection: {provider_status}",
    ]
    if queue := report.get('queue_state'):
        lines.append(
            f"- Research queue: {queue['urlscan_waiting']} awaiting urlscan, "
            f"{queue['cooldown']} waiting for retry, {queue['budget_deferred']} deferred by time budget, "
            f"{queue['next_run']} newly queued for the next run, {queue['stopped']} stopped after repeated failures"
        )
    lines += [
        '',
        '| Primary source | Status | Domains in source snapshot |',
        '| --- | --- | ---: |',
    ]
    for key, row in official['sources'].items():
        status = row['status']
        if status != 'completed':
            status = f"Partial. Previous data retained if available ({row['error']})"
        lines.append(f"| [{key}]({row['url']}) | {status} | {row['count']} |")
    return '\n'.join(lines) + '\n', partial


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    args = parser.parse_args()
    report = read_json(args.report)
    if 'confirmed_sources' in report:
        summary, partial = render_report(report)
    else:
        status = report['status']
        summary = f'## Shared provider collection\n\nStatus: **{status}**.\n'
        partial = status == 'partial'
        for project, counts in sorted(report.get('queued_urlscan', {}).items()):
            summary += f"- {project}: {counts['cached']} of {counts['reserved']} queued searches cached\n"
    if summary_path := os.environ.get('GITHUB_STEP_SUMMARY'):
        with Path(summary_path).open('a', encoding='utf-8') as output:
            output.write(summary)
    print(summary)
    if partial:
        print('::error title=Partial update::See the run summary. Available validated results were published.')
        raise SystemExit(1)


if __name__ == '__main__':
    main()
