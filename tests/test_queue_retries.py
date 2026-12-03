"""Regression cases for bounded retries and shared passive lookup scheduling."""
import copy
import datetime as dt
import json
import pathlib
import sys
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'scripts'))
import providers
import refresh
import research

AT = '2026-12-03T12:00:00+00:00'
HOST = 'known.example.org'
KEY = 'domain:' + HOST
ERROR = {'query': 'ct:' + KEY, 'error': 'OSError'}
ENABLED = {'urlscan': True, 'censys': False}


class QueueRetryTests(unittest.TestCase):
    def setUp(self):
        self.registry = research.empty_registry()
        research.ensure_indicator(self.registry, HOST, 'bootstrap')
        self.registry['indicators'][KEY]['status'] = 'historical'
        refresh.enqueue(self.registry, KEY, ['ct'])

    def run_research(self, days=0, action=None, deadline=10):
        at = (research.timestamp(AT) + dt.timedelta(days=days)).isoformat()
        with patch.object(refresh, 'FEEDS', []), patch.object(refresh, 'POLICY', {}), \
                patch.object(refresh, 'select_seeds', return_value=[]), \
                patch.object(refresh, 'task', side_effect=action) as task:
            result = refresh.run(self.registry, time.monotonic() + deadline, at, set())
        return result, task

    def test_ct_cooldown_then_stop_survives_requeue(self):
        report, task = self.run_research(action=OSError('provider failed'))
        task.assert_called_once()
        self.assertEqual(report['queue_state']['cooldown'], 1)
        _, task = self.run_research(days=.5, action=OSError)
        task.assert_not_called()
        _, task = self.run_research(days=1, action=OSError)
        task.assert_called_once()
        _, task = self.run_research(days=2, action=OSError)
        task.assert_not_called()
        report, task = self.run_research(days=3, action=OSError)
        task.assert_called_once()
        self.assertEqual(report['queue_state']['stopped'], 1)
        refresh.enqueue(self.registry, KEY, ['ct'])
        self.assertEqual(self.registry['queue'], [])
        report, task = self.run_research(days=4, action=OSError)
        task.assert_not_called()
        self.assertEqual(report['status'], 'completed')

    def test_legacy_ct_failure_is_counted_once_but_urlscan_miss_spends_no_retry(self):
        refresh.enqueue(self.registry, KEY, ['urlscan'])
        previous = {'observed_at': AT, 'errors': [ERROR, {'query': 'urlscan:' + KEY, 'error': 'OSError'}]}
        refresh.import_previous_failures(self.registry, previous)
        refresh.import_previous_failures(self.registry, previous)
        report, task = self.run_research(days=.5, action=refresh.UrlscanCachePending)
        self.assertEqual(task.call_args.args[2], 'urlscan')
        self.assertEqual(report['queue_state']['urlscan_waiting'], 1)
        self.assertEqual(report['queue_state']['cooldown'], 1)
        self.assertEqual(report['errors'], [])
        self.assertEqual(self.registry['indicators'][KEY]['task_retries']['ct']['count'], 1)
        self.assertNotIn('urlscan', self.registry['indicators'][KEY].get('last_attempts', {}))

    def test_success_clears_retry_in_trusted_publisher(self):
        self.run_research(action=OSError)
        previous = copy.deepcopy(self.registry)
        report, task = self.run_research(days=1)
        task.assert_called_once()
        self.assertEqual(report['status'], 'completed')
        merged = research.merge_measurements(previous, self.registry)
        self.assertEqual(merged['indicators'][KEY]['task_retries'], {})
        self.assertEqual(merged['queue'], [])

    def test_provider_failure_counts_once_even_if_the_snapshot_is_reused(self):
        self.registry['queue'] = []
        refresh.enqueue(self.registry, KEY, ['urlscan'])
        url = providers.search_url('page.domain:' + HOST)
        cache = {'search_failures': {url: {'at': AT, 'status': 502}}}
        with patch.object(refresh, 'PROVIDER_SNAPSHOT', cache):
            first, _ = self.run_research(action=refresh.UrlscanCachePending)
            again, _ = self.run_research(days=1, action=refresh.UrlscanCachePending)
        self.assertEqual(first['errors'], [{'query': 'urlscan:' + KEY, 'error': 'UrlscanHttp502'}])
        self.assertEqual(again['errors'], [])
        self.assertEqual(self.registry['indicators'][KEY]['task_retries']['urlscan']['count'], 1)
        self.assertEqual(again['queue_state']['urlscan_waiting'], 1)

    def test_expired_budget_preserves_task_without_failure(self):
        report, task = self.run_research(deadline=-1)
        task.assert_not_called()
        self.assertEqual(report['queue_state']['budget_deferred'], 1)
        self.assertEqual(report['errors'], [])
        self.assertNotIn('task_retries', self.registry['indicators'][KEY])

    def test_budget_expiring_during_task_does_not_spend_retry(self):
        def interrupted(*args):
            clock[0] = 15
            raise TimeoutError

        clock = [0]
        with patch.object(refresh, 'FEEDS', []), patch.object(refresh, 'POLICY', {}), \
                patch.object(refresh, 'select_seeds', return_value=[]), \
                patch.object(refresh.time, 'monotonic', side_effect=lambda: clock[0]), \
                patch.object(refresh, 'task', side_effect=interrupted):
            report = refresh.run(self.registry, 15, AT, set())
        self.assertEqual(report['queue_state']['budget_deferred'], 1)
        self.assertNotIn('task_retries', self.registry['indicators'][KEY])


class UrlscanQueueTests(unittest.TestCase):
    def build_inputs(self):
        inputs = {}
        for slug in providers.PROJECTS:
            registry = research.empty_registry()
            for i in range(50):
                key = research.ensure_indicator(registry, f'historical{i:02}.example.org', 'bootstrap')
                registry['indicators'][key]['status'] = 'historical'
                refresh.enqueue(registry, key, ['urlscan'])
            candidate = research.ensure_indicator(registry, 'candidate.example.org')
            refresh.enqueue(registry, candidate, ['urlscan'])
            inputs[slug] = registry, {'asset_paths': ['/asset.js'] if slug == 'adfection' else []}
        return inputs

    def test_legacy_reservation_catches_up_only_missing_lookups_within_unspent_budget(self):
        inputs = self.build_inputs()
        legacy = {'days': {AT[:10]: {
            'search': 49, 'retrieve': 200, 'censys': 2,
            'reserved': ['urlscan:adfection', 'urlscan:pegasus', 'censys:adfection', 'censys:pegasus'],
        }}}
        snapshots = {}
        for slug, (registry, _) in inputs.items():
            historical = [item['value'] for item in registry['indicators'].values()
                          if item['status'] == 'historical']
            rotated = set(refresh.select_seeds(historical, research.timestamp(AT).date()))
            cached = next(host for host in historical if host not in rotated)
            cache_url = providers.search_url('page.domain:' + cached)
            snapshots[slug] = {'responses': {
                cache_url: {'fetched_at': AT, 'body': {'results': []}},
            }}
        state, plan = providers.prepare(legacy, inputs, ENABLED, AT, 'first', snapshots)
        day = state['days'][AT[:10]]
        self.assertEqual((day['search'], day['retrieve'], day['censys']), (80, 200, 2))
        self.assertEqual({slug: len(spec['searches']) for slug, spec in plan['projects'].items()},
                         {'adfection': 15, 'pegasus': 16})
        for slug, spec in plan['projects'].items():
            self.assertTrue(all(entry['from_queue'] for entry in spec['searches']))
            self.assertTrue(all('candidate' not in entry['url'] and 'filename' not in entry['url']
                                for entry in spec['searches']))
            self.assertFalse(set(snapshots[slug]['responses']) & {entry['url'] for entry in spec['searches']})
        _, next_plan = providers.prepare(state, inputs, ENABLED, AT, 'again', {})
        self.assertTrue(all(not spec['searches'] for spec in next_plan['projects'].values()))

    def test_actual_provider_error_is_saved_but_quota_stop_is_not_a_domain_failure(self):
        inputs = self.build_inputs()
        _, plan = providers.prepare({}, inputs, ENABLED, AT, 'first', {})
        domain_url = plan['projects']['adfection']['searches'][0]['url']
        def lookup(provider, url, seconds):
            status = 200 if url.endswith('/quotas') else 502 if url == domain_url else 429
            return {'status': status, 'data': {}}
        with patch.object(providers, 'utcnow', return_value=AT):
            snapshots, report = providers.collect(plan, call=lookup, sleep=lambda _: None)
            self.assertTrue(providers.validate_snapshots(snapshots))
        self.assertEqual(snapshots['adfection']['search_failures'], {
            domain_url: {'at': AT, 'status': 502},
        })
        self.assertEqual(snapshots['pegasus']['search_failures'], {})
        self.assertEqual(report['blocked'], {'urlscan': 'http-429'})

    def test_first_daily_run_serves_backlog_and_workers_consume_cached_empty_results(self):
        inputs = self.build_inputs()
        state, plan = providers.prepare({}, inputs, ENABLED, AT, 'first', {})
        self.assertEqual(state['days'][AT[:10]]['search'], 80)

        def lookup(provider, url, seconds):
            self.assertEqual(provider, 'urlscan')
            providers.valid_request(provider, url)
            return {'status': 200, 'data': {'results': []}}

        with patch.object(providers, 'utcnow', return_value=AT):
            snapshots, report = providers.collect(plan, call=lookup, sleep=lambda _: None)
        for slug, spec in plan['projects'].items():
            searches = [entry for entry in spec['searches'] if entry.get('from_queue')]
            self.assertTrue(searches)
            self.assertEqual(report['queued_urlscan'][slug]['cached'], len(searches))
            with patch.object(refresh, 'PROVIDER_SNAPSHOT', snapshots[slug]), \
                    patch.object(refresh, 'utcnow', return_value=AT), \
                    patch.object(refresh.subprocess, 'run') as worker:
                self.assertEqual(json.loads(refresh.fetch(searches[0]['url'], time.monotonic() + 1)),
                                 {'results': []})
            worker.assert_not_called()


if __name__ == '__main__':
    unittest.main()
