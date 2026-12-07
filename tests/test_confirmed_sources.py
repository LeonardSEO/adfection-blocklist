"""Regression cases for published indicators, partial collection and list output."""
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'scripts'))
import build
import confirmed_sources
import publish
import report_update
import research


class ConfirmedSourcesTests(unittest.TestCase):
    def test_partial_sources_publish_explicit_new_domains_and_keep_previous_data(self):
        slug = next(name for name in build.LISTS if '-' not in name)
        family = 'pegasus' if slug == 'pegasus' else 'discover-tech'
        statement = {
            'url': 'https://citizenlab.ca/report/',
            'format': 'html', 'heading': 'Indicators', 'block': 'pre',
            'sections': {'Domains': family}, 'minimum': 1,
        }
        feed = {
            'url': 'https://raw.githubusercontent.com/publisher/repo/main/domains.txt',
            'format': 'domains', 'family': family, 'minimum': 1,
        }
        registry = research.empty_registry()
        historical = research.ensure_indicator(registry, 'historical.example.org', 'bootstrap')
        registry['indicators'][historical]['status'] = 'historical'
        research.ensure_indicator(registry, 'candidate.example.org')
        research.ensure_indicator(registry, 'confirmed.example.org')
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            artifact = root / 'measurements'
            sources = root / 'artifact'
            sources.mkdir()
            research.write_json(root / confirmed_sources.CONFIG, {'statement': statement, 'feed': feed})
            research.write_json(root / confirmed_sources.SNAPSHOT, {
                'feed': {'sha256': 'a' * 64, 'domains': {'previous.example.org': family}},
            })
            research.write_json(root / 'research/registry.json', registry)
            research.write_json(root / 'research/detectors.json', {'detectors': []})
            research.write_json(root / 'sources/bootstrap.json', {'indicators': {historical: {'sources': []}}})
            research.write_json(artifact / 'research/registry.json', registry)
            research.write_json(artifact / 'candidates/latest.json', {
                'status': 'completed', 'completed_queries': [], 'pending_tasks': 0,
            })
            official_html = (
                '<h2>Indicators</h2><h3>Domains</h3><pre>confirmed[.]example.org/getAd\n'
                'allowlisted.example.org\n</pre><h2>Unrelated</h2>'
                '<h3>Domains</h3><pre>outside.example.org</pre>'
            )
            responses = {
                statement['url']: official_html.encode(),
                feed['url']: b'<html>Unexpected error page</html>',
            }

            def fetch(command, **_):
                return subprocess.CompletedProcess(command, 0, stdout=responses[command[2]])

            with patch.object(confirmed_sources.subprocess, 'run', side_effect=fetch):
                confirmed_sources.collect(sources, root)
            (root / 'allowlist.txt').write_text('allowlisted.example.org\n', encoding='utf-8')
            (root / 'README.md').write_text('Fixture\n', encoding='utf-8')
            with patch.object(publish, 'ROOT', root), patch.multiple(
                    build, ROOT=root, SOURCES=root / 'sources', OUT=root / 'lists',
                    APPROVED=root / 'approved.txt', ALLOWLIST=root / 'allowlist.txt'):
                with patch('sys.argv', ['publish.py', '--measurements', str(artifact),
                                        '--confirmed-sources', str(sources)]):
                    publish.main()
                domains = build.load_domains()
                self.assertEqual(set(domains), {
                    'confirmed.example.org', 'historical.example.org', 'previous.example.org',
                })
                build.write_all(sorted(domains), domains)
            combined = (root / f'lists/domains/{slug}.txt').read_text(encoding='utf-8')
            discovered = (root / f'lists/domains/{slug}-discovered.txt').read_text(encoding='utf-8')
            self.assertIn('confirmed.example.org\n', combined)
            self.assertNotIn('confirmed.example.org\n', discovered)
            report = research.read_json(root / 'candidates/latest.json')
            self.assertEqual(report['confirmed_sources']['added'], 1)
            self.assertEqual(report['confirmed_sources']['sources']['feed']['status'], 'partial')
            summary, partial = report_update.render_report(report)
            self.assertTrue(partial)
            self.assertIn('Previous data retained', summary)

    def test_healthy_sources_do_not_hide_partial_research(self):
        report = {
            'status': 'partial', 'completed_queries': ['source'], 'pending_tasks': 4,
            'confirmed_sources': {'sources': {}, 'added': 0, 'removed': 0},
        }
        summary, partial = report_update.render_report(report)
        self.assertTrue(partial)
        self.assertIn('4 pending tasks', summary)
        report.update(status='completed', pending_tasks=0)
        self.assertFalse(report_update.render_report(report)[1])

    def test_partial_reports_warn_after_publication(self):
        script = pathlib.Path(report_update.__file__)
        research_report = {
            'status': 'partial', 'completed_queries': [], 'pending_tasks': 1,
            'confirmed_sources': {'sources': {}, 'added': 0, 'removed': 0},
        }
        provider_report = {'status': 'partial'}
        with tempfile.TemporaryDirectory() as directory:
            report_path = pathlib.Path(directory) / 'report.json'
            summary_path = pathlib.Path(directory) / 'summary.md'
            env = dict(os.environ, GITHUB_STEP_SUMMARY=str(summary_path))
            for report, summary_text in (
                (research_report, '## Partial update'),
                (provider_report, 'Status: **partial**'),
            ):
                with self.subTest(summary=summary_text):
                    summary_path.unlink(missing_ok=True)
                    research.write_json(report_path, report)
                    result = subprocess.run(
                        [sys.executable, str(script), str(report_path)],
                        capture_output=True, text=True, env=env, check=True,
                    )
                    self.assertIn('::warning title=Partial update::', result.stdout)
                    self.assertIn(summary_text, summary_path.read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()
