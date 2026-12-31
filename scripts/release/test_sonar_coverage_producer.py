"""Exercise the attempt-bound coverage signing job in CI."""
import io
import json
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

from sonar_bridge import UPLOAD_STEPS
from test_ci_source_identity import WORKFLOW, source_jobs


RUN = 123
REVISION = 'a' * 40
PREDECESSOR = 'b2e6056cf83defac3ad84c16413f055dd9434694'
SCOPE = ("github.repository == 'lorconksu/veyport' && "
         "github.workflow_ref == format('lorconksu/veyport/.github/workflows/ci.yml@{0}', github.ref) && "
         "((github.event_name == 'push' && github.ref == 'refs/heads/main') || "
         "(github.event_name == 'pull_request' && github.base_ref == 'main' && "
         "github.event.pull_request.head.repo.full_name == github.repository))")


def job_fixture():
    run = {'id': RUN, 'run_attempt': 1, 'head_sha': REVISION, 'head_branch': 'main',
           'event': 'push', 'path': '.github/workflows/ci.yml'}
    metadata = {'actions/runs/123': run,
                'git/commits/' + REVISION: {'sha': REVISION, 'parents': [{'sha': PREDECESSOR}]}}
    env = {'GITHUB_REPOSITORY': 'lorconksu/veyport', 'GITHUB_EVENT_NAME': 'push',
           'GITHUB_REF': 'refs/heads/main', 'GITHUB_RUN_ID': str(RUN),
           'GITHUB_RUN_ATTEMPT': '1', 'GITHUB_SHA': REVISION, 'GITHUB_TOKEN': 'fixture',
           'GITHUB_WORKFLOW_REF': 'lorconksu/veyport/.github/workflows/ci.yml@refs/heads/main',
           'SOURCE_SHA': REVISION}
    expected = {}
    for group, name, artifact_id, character in (
            ('unit', 'coverage-v1', 42, 'b'), ('integration', 'coverage-integration-v1', 43, 'c')):
        name = f'{name}-{RUN}-1'
        digest = character * 64
        metadata[f'actions/artifacts/{artifact_id}'] = {'id': artifact_id, 'name': name,
            'digest': 'sha256:' + digest, 'expired': False, 'workflow_run': {'id': RUN, 'head_sha': REVISION}}
        env.update({f'{group.upper()}_ARTIFACT_ID': str(artifact_id), f'{group.upper()}_ARTIFACT_DIGEST': digest})
        expected.update({group + '_name': name + '.zip', group + '_digest': 'sha256:' + digest})
    return metadata, env, expected


class SonarCoverageProducerTests(unittest.TestCase):
    def test_reusable_callers_raise_ceiling_only_for_the_ci_call(self):
        for name in ('release.yml', 'staging.yml'):
            with self.subTest(workflow=name):
                text = WORKFLOW.with_name(name).read_text()
                caller = re.search(r'(?ms)^  required-ci:\n(.*?)(?=^  [\w-]+:|\Z)', text)[1]
                self.assertIn('    uses: ./.github/workflows/ci.yml\n', caller)
                scope = r'(?m)^      (id-token|attestations): write$'
                self.assertCountEqual(re.findall(scope, caller), ('attestations', 'id-token'))
                self.assertCountEqual(re.findall(r'(?m)^ +(id-token|attestations): write$', text),
                                      ('attestations', 'id-token'))
                for permission in ('contents', 'actions'):
                    self.assertIn(f'      {permission}: write\n', caller)
        ci = WORKFLOW.read_text()
        self.assertIn('permissions:\n  contents: read\n\njobs:', ci)
        job = source_jobs()['sonar-coverage-attestation']
        for permission in ('attestations', 'id-token'):
            self.assertEqual(ci.count(f'{permission}: write'), 1)
            self.assertIn(f'{permission}: write', job)

    def assert_signer_contract(self, job):
        header, marker, steps = job.partition('    steps:\n')
        self.assertTrue(marker, 'signer steps are missing')
        self.assertEqual(header.splitlines(), [
            '  sonar-coverage-attestation:',
            '    if: ' + SCOPE,
            '    needs: [test, integration]',
            '    runs-on: ubuntu-latest',
            '    timeout-minutes: 10',
            '    permissions:',
            '      contents: read',
            '      actions: read',
            '      id-token: write',
            '      attestations: write',
        ])

        steps = re.split(r'(?m)^      - ', steps.rstrip())
        self.assertEqual(len(steps), 4, 'signer must contain the resolver and exactly two attestations')
        self.assertEqual(steps[0], '')
        resolver, unit, integration = steps[1:]
        config, marker, script = resolver.partition('\n        run: |\n')
        self.assertTrue(marker, 'isolated resolver is missing')
        self.assertEqual(config.splitlines(), [
            'name: Resolve the two exact coverage ZIP identities from this CI attempt',
            '        id: coverage',
            '        working-directory: ${{ runner.temp }}',
            '        env:',
            '          GITHUB_TOKEN: ${{ github.token }}',
            '          SOURCE_SHA: ${{ github.event.pull_request.head.sha || github.sha }}',
            '          HEAD_REPOSITORY: ${{ github.event.pull_request.head.repo.full_name }}',
            '          UNIT_ARTIFACT_ID: ${{ needs.test.outputs.qualification-coverage-id }}',
            '          UNIT_ARTIFACT_DIGEST: ${{ needs.test.outputs.qualification-coverage-digest }}',
            '          INTEGRATION_ARTIFACT_ID: ${{ needs.integration.outputs.qualification-coverage-id }}',
            '          INTEGRATION_ARTIFACT_DIGEST: ${{ needs.integration.outputs.qualification-coverage-digest }}',
        ])
        resolver_lines = script.rstrip().splitlines()
        self.assertGreater(len(resolver_lines), 2)
        self.assertEqual(resolver_lines[0], "          python3 -I -S - <<'PY'")
        self.assertEqual(resolver_lines[-1], '          PY')
        self.assertNotIn('          PY', resolver_lines[1:-1])

        for group, step in (('unit', unit), ('integration', integration)):
            self.assertEqual(step.rstrip().splitlines(), [
                f'name: Sign exact {group} coverage ZIP identity',
                '        uses: actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2',
                '        with:',
                '          subject-name: ${{ steps.coverage.outputs.' + group + '_name }}',
                '          subject-digest: ${{ steps.coverage.outputs.' + group + '_digest }}',
                '          show-summary: false',
            ])

    def test_fresh_main_signer_is_isolated_from_source_and_credentials(self):
        workflow_header = WORKFLOW.read_text().split('\njobs:\n', 1)[0]
        self.assertNotRegex(workflow_header, r'''(?m)^["']?(env|defaults)["']? *:''')
        self.assert_signer_contract(source_jobs()['sonar-coverage-attestation'])

    def test_signer_guard_rejects_extra_steps_and_working_directory_changes(self):
        job = source_jobs()['sonar-coverage-attestation']
        for label, original, replacement in (
                ('bare checkout', '    steps:\n', '    steps:\n'
                 '      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803\n'),
                ('extra run', '    steps:\n', '    steps:\n'
                 '      - name: Extra command\n        run: python3 ./candidate.py\n'),
                ('working directory', 'working-directory: ${{ runner.temp }}',
                 'working-directory: ${{ github.workspace }}'),
                ('job defaults', '    steps:\n', '    defaults:\n      run:\n'
                 '        working-directory: ${{ github.workspace }}\n    steps:\n'),
                ('trailing shell command', '          PY\n',
                 '          PY\n          python3 ./candidate.py\n'),
                ('resolver environment', '        env:\n',
                 '        env:\n          BASH_ENV: ${{ github.workspace }}/startup\n'),
                ('unapproved attestation input', '          show-summary: false',
                 '          show-summary: false\n          push-to-registry: true')):
            with self.subTest(label=label):
                self.assertIn(original, job)
                with self.assertRaises(AssertionError):
                    self.assert_signer_contract(job.replace(original, replacement, 1))

    def test_signed_uploads_match_bridge_step_names_and_keep_legacy_coverage_usable(self):
        jobs = source_jobs()
        for job, group, legacy, prefix in (('test', 'unit', 'coverage', 'coverage-v1'),
                                           ('integration', 'integration', 'coverage-integration', 'coverage-integration-v1')):
            with self.subTest(job=job):
                block = jobs[job]
                name = UPLOAD_STEPS[group]
                steps = block.split(f'      - name: {name}\n')
                self.assertEqual(len(steps), 2)
                upload = steps[1].split('\n      - ', 1)[0]
                self.assertIn('        if: ' + SCOPE + '\n        id: qualification-coverage\n', upload)
                self.assertNotIn('continue-on-error', upload)
                names = (legacy, prefix + '-${{ github.run_id }}-${{ github.run_attempt }}')
                self.assertIn(f'          name: {names[1]}\n', upload)
                profiles = []
                for artifact in names:
                    match = re.search(r'(?m)^          name: ' + re.escape(artifact) +
                                      r'\n          path: \|\n((?:            [^\n]+\n)+)', block)
                    self.assertIsNotNone(match, artifact)
                    profiles.append(match[1])
                self.assertEqual(profiles[0], profiles[1])
                self.assertIn('          name: ' + legacy + '\n', jobs['sonarcloud-legacy'])

    def run_resolver(self, metadata, env, output):
        job = source_jobs().get('sonar-coverage-attestation', '')
        match = re.search(r"python3 -I -S - <<'PY'\n(.+?)\n          PY\n", job, re.S)
        self.assertIsNotNone(match, 'isolated coverage identity resolver is missing')
        script = '\n'.join(line[10:] for line in match[1].splitlines())

        class FixtureOpener:
            def open(self, request, timeout):
                prefix = 'https://api.github.com/repos/lorconksu/veyport/'
                if not request.full_url.startswith(prefix) or request.get_method() != 'GET':
                    raise AssertionError('unexpected GitHub request')
                return io.BytesIO(json.dumps(metadata[request.full_url[len(prefix):]]).encode())

        with patch.dict(os.environ, {**env, 'GITHUB_OUTPUT': str(output)}, clear=True), \
                patch('urllib.request.build_opener', return_value=FixtureOpener()):
            exec(compile(script, '<coverage identity resolver>', 'exec'), {})

    def test_resolver_returns_only_exact_artifact_subjects(self):
        metadata, env, expected = job_fixture()
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'output'
            self.run_resolver(metadata, env, output)
            self.assertEqual(dict(line.split('=', 1) for line in output.read_text().splitlines()), expected)

    def test_resolver_rejects_changed_run_or_artifact_before_emitting_any_subject(self):
        for key, changes in (
                ('actions/runs/123', {'run_attempt': 2}),
                ('actions/runs/123', {'head_sha': 'b' * 40}),
                ('actions/runs/123', {'event': 'pull_request'}),
                ('actions/artifacts/43', {'expired': True}),
                ('actions/artifacts/43', {'name': 'coverage-integration-v1-123-2'}),
                ('actions/artifacts/43', {'digest': 'sha256:' + 'f' * 64}),
                ('actions/artifacts/43', {'workflow_run': {'id': 198, 'head_sha': REVISION}})):
            with self.subTest(changes=changes), tempfile.TemporaryDirectory() as directory:
                metadata, env, _ = job_fixture()
                metadata[key].update(changes)
                output = Path(directory) / 'output'
                with self.assertRaises(ValueError):
                    self.run_resolver(metadata, env, output)
                self.assertFalse(output.exists())

    def test_resolver_withholds_both_subjects_when_an_upload_fails(self):
        metadata, env, _ = job_fixture()
        env['INTEGRATION_ARTIFACT_ID'] = ''
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'output'
            with self.assertRaises(ValueError):
                self.run_resolver(metadata, env, output)
            self.assertFalse(output.exists())

    def test_resolver_rejects_unbound_sources_before_api(self):
        for changes in ({'GITHUB_EVENT_NAME': 'pull_request'}, {'GITHUB_REF': 'refs/tags/v2.0.58'},
                        {'GITHUB_RUN_ATTEMPT': '0'}, {'SOURCE_SHA': 'f' * 40},
                        {'GITHUB_WORKFLOW_REF': 'lorconksu/veyport/.github/workflows/release.yml@refs/heads/main'},
                        {'GITHUB_REPOSITORY': 'somewhere/veyport'}):
            with self.subTest(changes=changes), tempfile.TemporaryDirectory() as directory:
                _, env, _ = job_fixture()
                output = Path(directory) / 'output'
                with self.assertRaises(ValueError):
                    self.run_resolver({}, {**env, **changes}, output)
                self.assertFalse(output.exists())

    def test_pull_request_rerun_is_bound_to_head_and_merge_parent(self):
        metadata, env, _ = job_fixture()
        merge = 'c' * 40
        ref = 'refs/pull/150/merge'
        env.update(GITHUB_EVENT_NAME='pull_request', GITHUB_HEAD_REF='topic', GITHUB_BASE_REF='main',
                   HEAD_REPOSITORY=env['GITHUB_REPOSITORY'], GITHUB_REF=ref, GITHUB_SHA=merge,
                   GITHUB_WORKFLOW_REF=env['GITHUB_WORKFLOW_REF'].split('@')[0] + '@' + ref,
                   GITHUB_RUN_ATTEMPT='2')
        metadata['actions/runs/123'].update(event='pull_request', head_branch='topic', run_attempt=2)
        metadata['git/commits/' + merge] = dict(sha=merge, parents=[dict(sha=PREDECESSOR), dict(sha=REVISION)])
        for key in ('actions/artifacts/42', 'actions/artifacts/43'):
            metadata[key]['name'] = metadata[key]['name'][:-1] + '2'
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'output'
            self.run_resolver(metadata, env, output)
            self.assertIn('coverage-v1-123-2.zip', output.read_text())
            output.unlink()
            for change in (dict(HEAD_REPOSITORY='fork/repo'), dict(GITHUB_BASE_REF='other'),
                           dict(GITHUB_HEAD_REF='other'), dict(GITHUB_RUN_ATTEMPT='1')):
                with self.assertRaises(ValueError):
                    self.run_resolver(metadata, {**env, **change}, output)
            metadata['git/commits/' + merge]['parents'].reverse()
            with self.assertRaises(ValueError):
                self.run_resolver(metadata, env, output)
            self.assertFalse(output.exists())
