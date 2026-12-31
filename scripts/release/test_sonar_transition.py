"""Limit the one-workflow transition to the reviewed stable release pull request."""
from pathlib import Path
import unittest

import sonar_bridge as bridge


class ReleaseWorkflowAdmission(unittest.TestCase):
    def test_transition_is_exact_and_pr_only(self):
        data = Path(__file__).with_name('fixtures').joinpath('sonar-transition/release-ci.yml.txt').read_bytes()
        path = '.github/workflows/ci.yml'
        approved = {path: bridge.sha(b'main workflow')}
        run = dict(path=path, event='pull_request', head_branch='fix/stable-tag-sonar-gate')
        ref = 'refs/pull/139/merge'
        bridge.require_workflow_digest(approved, path, bridge.sha(data), run, ref)
        bridge.require_workflow_digest(approved, path, approved[path], run, ref)
        for source, target, proposed in (
                (run, 'refs/pull/140/merge', data),
                (dict(run, head_branch='other'), ref, data),
                (dict(run, event='push'), ref, data),
                (dict(run, path='.github/workflows/release.yml'), ref, data),
                (run, ref, data + b'\n')):
            with self.subTest(source=source, ref=target), self.assertRaises(ValueError):
                bridge.require_workflow_digest(approved, path, bridge.sha(proposed), source, target)
