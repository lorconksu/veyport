"""The required CI check must consume a successful, exact, trusted gate."""
import hashlib
import json
import subprocess
import textwrap
from pathlib import Path
import unittest

import sonar_bridge as bridge
from test_ci_source_identity import WORKFLOW, source_jobs


class AutomaticSonar(unittest.TestCase):
    def test_approved_bytes_match_the_live_controls(self):
        root = WORKFLOW.parents[2]
        registry = json.loads((root / bridge.APPROVALS).read_bytes())
        for path, digest in {**registry['workflow_sha256'], **registry['producer_sha256'],
                             'sonar-project.properties': bridge.PROFILE}.items():
            with self.subTest(path=path):
                self.assertEqual(hashlib.sha256((root / path).read_bytes()).hexdigest(), digest)

    def test_ci_and_release_approve_identical_shared_coverage_controls(self):
        root = WORKFLOW.parents[2]
        direct = json.loads((root / bridge.LEGACY_APPROVALS).read_bytes())
        release = json.loads((root / bridge.APPROVALS).read_bytes())
        self.assertEqual(direct['producer_sha256'], release['producer_sha256'])
        self.assertEqual(set(direct['workflow_sha256']), bridge.SOURCE_WORKFLOWS)
        self.assertEqual(set(release['workflow_sha256']), bridge.APPROVED_WORKFLOW_FILES)
        for path, digest in direct['workflow_sha256'].items():
            self.assertEqual(digest, release['workflow_sha256'][path], path)

    def test_required_check_is_unprivileged_and_always_decides(self):
        job = source_jobs()['sonarcloud']
        self.assertNotIn('environment:', job)
        self.assertNotIn('secrets.', job)
        self.assertIn("if: steps.path.outputs.stable == 'true'", job.split('path: candidate-source')[0])
        self.assertIn("vars.SONAR_CREDENTIAL_MODE == 'bridge' && !inputs.stable_sonar_required", job)
        self.assertIn('if: ${{ !cancelled() }}', job)
        self.assertIn('needs.sonar-coverage-attestation.result', job)
        self.assertIn('needs.sonarcloud-legacy.result', job)
        self.assertIn('--require-ci-gate', job)
        self.assertIn('ref: ${{ vars.SONAR_BRIDGE_TOOLING_REVISION }}', job)
        workflow = WORKFLOW.with_name('sonar-bridge.yml').read_text()
        self.assertIn('workflows: [CI, Release]', workflow)
        self.assertIn('pull-requests: read', workflow)
        self.assertEqual(workflow.count('secrets.SONAR_TOKEN'), 1)
        self.assertNotIn('secrets.', workflow.split('\n  scan:')[0])

    def test_result_must_be_a_successful_gate_for_this_source(self):
        for event, ref, branch, args in (
                ('pull_request', 'refs/pull/42/merge', 'topic',
                 '-Dsonar.pullrequest.key=42 -Dsonar.pullrequest.branch=topic -Dsonar.pullrequest.base=main'),
                ('push', 'refs/heads/main', 'main', '-Dsonar.branch.name=main')):
            source = dict(event=event, path='.github/workflows/ci.yml', head_branch=branch)
            context = dict(args=args, gate_args=args, quality_gate_wait='true', profile_sha256=bridge.PROFILE)
            result = dict(source=source, context=context, scan_status='success', task_id='task-42')
            bridge.require_ci_gate(result, event, ref)
            for invalid in (dict(scan_status='failure'), dict(scan_status='cancelled'), dict(task_id=''),
                            dict(source=dict(source, path='.github/workflows/release.yml')),
                            dict(context=dict(context, quality_gate_wait='false')),
                            dict(context=dict(context, args='other')), dict(context=dict(context, gate_args='other'))):
                with self.assertRaises(ValueError):
                    bridge.require_ci_gate({**result, **invalid}, event, ref)
            with self.assertRaises(ValueError):
                bridge.require_ci_gate(result, event, 'refs/pull/99/merge')

    def test_mode_check_cannot_succeed_with_a_skipped_or_failed_requirement(self):
        job = source_jobs()['sonarcloud']
        script = textwrap.dedent(job.split('        run: |\n', 1)[1].split('      - ', 1)[0])
        for mode, legacy in (('', 'success'), ('bridge', 'skipped')):
            env = dict(MODE=mode, LEGACY=legacy, SIGNING='success', TEST='success', INTEGRATION='success')
            for change in ({}, dict(MODE='unknown'), dict(SIGNING='skipped'), dict(SIGNING='failure'),
                           dict(TEST='failure'), dict(INTEGRATION='cancelled'), dict(LEGACY='failure'),
                           dict(LEGACY='success' if mode else 'skipped')):
                with self.subTest(mode=mode, change=change):
                    result = subprocess.run(['bash', '-c', script], env={**env, **change})
                    self.assertEqual(result.returncode == 0, not change)

    def test_callers_do_not_forward_a_sonar_secret(self):
        for name in ('release.yml', 'staging.yml'):
            caller = WORKFLOW.with_name(name).read_text()
            self.assertNotIn('SONAR_TOKEN', caller)
            self.assertIn('      pull-requests: read', caller)
        jobs = source_jobs()
        self.assertEqual([key for key, job in jobs.items() if 'secrets.SONAR_TOKEN' in job],
                         ['sonarcloud-legacy'])
        self.assertIn("if: vars.SONAR_CREDENTIAL_MODE == '' && !inputs.stable_sonar_required", jobs['sonarcloud-legacy'])
