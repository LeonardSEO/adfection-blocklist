"""Synchronize explicit domain indicators from configured primary publications."""
import argparse
import hashlib
from html.parser import HTMLParser
from pathlib import Path
import re
import subprocess
import sys

from research import DOMAIN_RE, ROOT, read_json, write_json

CONFIG = 'research/confirmed-sources.json'
SNAPSHOT = 'sources/confirmed.json'
HTML_HOST = re.compile(
    r'(\*\.[a-z0-9.\[\]-]+|[a-z0-9][a-z0-9.\[\]-]*)(?:/[^\s,]*)?(?:\s+\([^)]*\))?', re.I
)
HEADINGS = {'h1', 'h2', 'h3', 'h4'}


class IndicatorSections(HTMLParser):
    def __init__(self, heading, block):
        super().__init__()
        self.heading = heading
        self.block = block
        self.active = False
        self.head = None
        self.head_text = []
        self.section = None
        self.body = None
        self.blocks = {}

    def handle_starttag(self, tag, attrs):
        if tag in HEADINGS:
            self.head, self.head_text = tag, []
        elif self.active and self.section and tag == self.block:
            self.body = []
        elif self.body is not None and tag == 'br':
            self.body.append('\n')

    def handle_data(self, data):
        if self.head:
            self.head_text.append(data)
        if self.body is not None:
            self.body.append(data)

    def handle_endtag(self, tag):
        if tag == self.head:
            title = ' '.join(''.join(self.head_text).split())
            self.head = None
            if tag in ('h1', 'h2'):
                self.active = tag == 'h2' and title == self.heading
                self.section = None
            elif tag == 'h3' and self.active:
                self.section = title
        elif tag == self.block and self.body is not None:
            self.blocks.setdefault(self.section, []).append(''.join(self.body))
            self.body = None


def domain(value):
    name = value.strip().lower().replace('[.]', '.').rstrip('.')
    if not DOMAIN_RE.fullmatch(name):
        raise ValueError('Invalid domain indicator')
    return name


def parse_indicators(source, raw):
    body = raw.decode('utf-8-sig')
    if source['format'] == 'domains':
        names = {domain(line) for line in body.splitlines() if line.strip()}
        records = dict.fromkeys(names, source['family'])
    else:
        page = IndicatorSections(source['heading'], source['block'])
        page.feed(body)
        page.close()
        records = {}
        for section, family in source['sections'].items():
            matches = set()
            for block in page.blocks.get(section, []):
                for line in block.splitlines():
                    # Require an explicit indicator at the start of a row. Ignore prose and annotations.
                    for token in line.strip().split(','):
                        match = HTML_HOST.fullmatch(token.strip())
                        if not match:
                            break
                        host = match[1].removeprefix('*.')
                        if DOMAIN_RE.fullmatch(host.lower().replace('[.]', '.').rstrip('.')):
                            matches.add(domain(host))
            if not matches:
                raise ValueError('Expected indicator section is missing or empty')
            for name in sorted(matches):
                records[name] = family
    if len(records) < source['minimum']:
        raise ValueError('Indicator response is below the expected minimum')
    return records


def config(root):
    return read_json(root / CONFIG, {})


def validate_snapshot(entry, source):
    families = {source['family']} if source['format'] == 'domains' else set(source['sections'].values())
    if (set(entry) != {'sha256', 'domains'}
            or not re.fullmatch(r'[0-9a-f]{64}', entry['sha256'])
            or len(entry['domains']) < source['minimum']
            or any(name != domain(name) or family not in families for name, family in entry['domains'].items())):
        raise ValueError('Invalid source snapshot')


def read_snapshot(root):
    sources = config(root)
    snapshots = read_json(root / SNAPSHOT, {})
    for key, entry in snapshots.items():
        validate_snapshot(entry, sources[key])
    return snapshots


def published_domains(root):
    combined = {}
    for entry in read_snapshot(root).values():
        for name, family in entry['domains'].items():
            combined.setdefault(name, family)
    return combined


def collect(directory, root=ROOT):
    responses = {}
    for key, source in config(root).items():
        try:
            result = subprocess.run(
                [sys.executable, str(root / 'scripts/transport.py'), source['url'], '20', '', 'no-redirects'],
                capture_output=True, timeout=22, check=True,
            )
            records = parse_indicators(source, result.stdout)
        except subprocess.TimeoutExpired:
            responses[key] = {'error': 'Request timed out'}
        except subprocess.CalledProcessError:
            responses[key] = {'error': 'HTTPS request failed'}
        except UnicodeDecodeError:
            responses[key] = {'error': 'Source response is not UTF-8'}
        except ValueError as exc:
            responses[key] = {'error': str(exc)}
        else:
            responses[key] = {'sha256': hashlib.sha256(result.stdout).hexdigest(), 'domains': records}
    write_json(directory / 'sources.json', responses)


def apply_sources(root, directory):
    snapshots = read_snapshot(root)
    responses = read_json(directory / 'sources.json')
    results = {}
    for key, source in config(root).items():
        entry = responses.get(key, {'error': 'Source response is missing'})
        if 'error' in entry:
            results[key] = {
                'status': 'partial', 'error': entry['error'], 'url': source['url'],
                'count': len(snapshots.get(key, {}).get('domains', {})),
            }
        else:
            validate_snapshot(entry, source)
            snapshots[key] = entry
            results[key] = {'status': 'completed', 'count': len(entry['domains']), 'url': source['url']}
    write_json(root / SNAPSHOT, snapshots)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    collect(args.directory)


if __name__ == '__main__':
    main()
