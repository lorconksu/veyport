"""Exercise the attempt-bound coverage signing job in CI."""
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from sonar_bridge import UPLOAD_STEPS
from test_ci_source_identity import WORKFLOW, source_jobs


RUN = 123
REVISION = 'a' * 40
PREDECESSOR = 'b2e6056cf83defac3ad84c16413f055dd9434694'
CI_SCOPE = ("github.repository == 'lorconksu/veyport' && "
         "github.workflow_ref == format('lorconksu/veyport/.github/workflows/ci.yml@{0}', github.ref) && "
         "((github.event_name == 'push' && github.ref == 'refs/heads/main') || "
         "(github.event_name == 'pull_request' && github.base_ref == 'main' && "
         "github.event.pull_request.head.repo.full_name == github.repository))")


ATTEMPT = 2
REVISION = 'a' * 40
TAG = 'v2.0.58'
REF = 'refs/tags/' + TAG
RELEASE = '.github/workflows/release.yml'
CALLED_CI = {'path': 'lorconksu/veyport/.github/workflows/ci.yml@' + REVISION, 'ref': REF, 'sha': REVISION}
REPO = {'id': 1188082218, 'full_name': 'lorconksu/veyport', 'private': False}
STABLE_SCOPE = ("inputs.stable_sonar_required && vars.SONAR_CREDENTIAL_MODE == 'bridge' "
         "&& github.repository == 'lorconksu/veyport' && github.ref_type == 'tag' "
         "&& (github.event_name == 'push' || github.event_name == 'workflow_dispatch') "
         "&& startsWith(github.ref, 'refs/tags/v') "
         "&& github.workflow_ref == format('lorconksu/veyport/.github/workflows/release.yml@{0}', github.ref)")


def stable_fixture(event='push'):
    run = {'id': RUN, 'run_attempt': ATTEMPT, 'head_sha': REVISION, 'head_branch': TAG,
           'event': event, 'path': RELEASE, 'status': 'in_progress', 'repository': REPO,
           'head_repository': REPO, 'referenced_workflows': [CALLED_CI]}
    metadata = {'actions/runs/123': run.copy(), 'actions/runs/123/attempts/2': run.copy(),
                'commits/refs%2Ftags%2F' + TAG: {'sha': REVISION},
                'compare/' + REVISION + '...main': {'status': 'ahead', 'merge_base_commit': {'sha': REVISION}}}
    env = {'GITHUB_REPOSITORY': 'lorconksu/veyport', 'GITHUB_EVENT_NAME': event,
           'GITHUB_REF': REF, 'GITHUB_RUN_ID': str(RUN), 'GITHUB_REF_TYPE': 'tag',
           'GITHUB_RUN_ATTEMPT': str(ATTEMPT), 'GITHUB_SHA': REVISION, 'GITHUB_TOKEN': 'fixture',
           'GITHUB_WORKFLOW_REF': 'lorconksu/veyport/' + RELEASE + '@' + REF,
           'SONAR_CREDENTIAL_MODE': 'bridge', 'STABLE_SONAR_REQUIRED': 'true', 'SOURCE_SHA': REVISION}
    expected = {}
    for group, name, artifact_id, character in (
            ('unit', 'coverage-v1', 42, 'b'), ('integration', 'coverage-integration-v1', 43, 'c')):
        name = f'{name}-{RUN}-{ATTEMPT}'
        digest = character * 64
        metadata[f'actions/artifacts/{artifact_id}'] = {'id': artifact_id, 'name': name,
            'digest': 'sha256:' + digest, 'expired': False, 'workflow_run': {'id': RUN, 'head_sha': REVISION}}
        env.update({f'{group.upper()}_ARTIFACT_ID': str(artifact_id), f'{group.upper()}_ARTIFACT_DIGEST': digest})
        expected.update({group + '_name': name + '.zip', group + '_digest': 'sha256:' + digest})
    return metadata, env, expected


SCOPE = f'({CI_SCOPE}) || ({STABLE_SCOPE})'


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
                    level = 'read' if name == 'release.yml' else 'write'
                    self.assertIn(f'      {permission}: {level}\n', caller)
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
            '          SONAR_CREDENTIAL_MODE: ${{ vars.SONAR_CREDENTIAL_MODE }}',
            '          STABLE_SONAR_REQUIRED: ${{ inputs.stable_sonar_required }}',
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

    def test_release_resolver_returns_only_exact_artifact_subjects(self):
        for event in ('push', 'workflow_dispatch'):
            metadata, env, expected = stable_fixture(event)
            with self.subTest(event=event), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / 'output'
                self.run_resolver(metadata, env, output)
                self.assertEqual(dict(line.split('=', 1) for line in output.read_text().splitlines()), expected)

    def test_release_resolver_rejects_changed_run_or_artifact_before_emitting_any_subject(self):
        for key, changes in (
                ('actions/runs/123', {'run_attempt': 3}),
                ('actions/runs/123/attempts/2', {'run_attempt': 1}),
                ('actions/runs/123', {'head_sha': 'b' * 40}),
                ('actions/runs/123/attempts/2', {'referenced_workflows': [{**CALLED_CI, 'ref': 'refs/heads/' + TAG}]}),
                ('commits/refs%2Ftags%2F' + TAG, {'sha': 'b' * 40}),
                ('compare/' + REVISION + '...main', {'status': 'diverged'}),
                ('actions/artifacts/43', {'expired': True}),
                ('actions/artifacts/43', {'name': 'coverage-integration-v1-123-1'}),
                ('actions/artifacts/43', {'digest': 'sha256:' + 'f' * 64}),
                ('actions/artifacts/43', {'workflow_run': {'id': 198, 'head_sha': REVISION}})):
            with self.subTest(changes=changes), tempfile.TemporaryDirectory() as directory:
                metadata, env, _ = stable_fixture()
                metadata[key].update(changes)
                output = Path(directory) / 'output'
                with self.assertRaises(ValueError):
                    self.run_resolver(metadata, env, output)
                self.assertFalse(output.exists())

    def test_release_resolver_withholds_both_subjects_when_an_upload_fails(self):
        metadata, env, _ = stable_fixture()
        env['INTEGRATION_ARTIFACT_ID'] = ''
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'output'
            with self.assertRaises(ValueError):
                self.run_resolver(metadata, env, output)
            self.assertFalse(output.exists())

    def test_release_resolver_withholds_subjects_for_nonrelease_or_disabled_mode_before_api(self):
        for changes in ({'GITHUB_EVENT_NAME': 'pull_request'}, {'GITHUB_REF': 'refs/heads/' + TAG},
                        {'GITHUB_REF': REF + '-rc.1'}, {'GITHUB_REF_TYPE': 'branch'},
                        {'GITHUB_RUN_ATTEMPT': '0'}, {'SONAR_CREDENTIAL_MODE': 'off'},
                        {'STABLE_SONAR_REQUIRED': 'false'},
                        {'GITHUB_WORKFLOW_REF': 'lorconksu/veyport/.github/workflows/staging.yml@' + REF},
                        {'GITHUB_REPOSITORY': 'somewhere/veyport'}):
            with self.subTest(changes=changes), tempfile.TemporaryDirectory() as directory:
                _, env, _ = stable_fixture()
                output = Path(directory) / 'output'
                with self.assertRaises(ValueError):
                    self.run_resolver({}, {**env, **changes}, output)
                self.assertFalse(output.exists())


class DeliveryAttemptTests(unittest.TestCase):
    def delivery_jobs(self):
        workflow = WORKFLOW.with_name('delivery.yml').read_text().split('\njobs:\n', 1)[1]
        return {match[1]: match[2] for match in re.finditer(r'(?ms)^  ([\w-]+):\n(.*?)(?=^  [\w-]+:|\Z)', workflow)}

    def run_guard(self, job, environment):
        match = re.search(r'(?ms)^      - name: Require current stable Sonar evidence\n(.*?)(?=^      - |\Z)', job)
        self.assertIsNotNone(match, 'Delivery must validate evidence on each job invocation')
        self.assertLess(job.index(match[0]), job.index('actions/checkout@'))
        script = match[1].split('        run: |\n', 1)[1]
        return subprocess.run(['bash', '-c', '\n'.join(line[10:] for line in script.splitlines())],
                              env=environment, capture_output=True)

    def test_delivery_reserves_its_only_github_write_permission_for_publication(self):
        header = WORKFLOW.with_name('delivery.yml').read_text().split('\njobs:\n', 1)[0]
        self.assertIn('\npermissions:\n  contents: read\n', header)
        self.assertNotRegex(header, r'(?m)^ +[\w-]+: write$')
        jobs = self.delivery_jobs()
        for name, level in (('build-and-scan', 'read'), ('publish', 'write')):
            with self.subTest(job=name):
                job = jobs[name]
                permissions = re.search(r'(?m)^    permissions:\n((?:      [\w-]+: [\w-]+\n)+)', job)
                self.assertIsNotNone(permissions)
                self.assertEqual(permissions[1], f'      contents: {level}\n')
        self.assertIn('persist-credentials: false', jobs['build-and-scan'])

    def test_current_gate_and_build_evidence_can_proceed_in_each_full_attempt(self):
        jobs = self.delivery_jobs()
        for attempt in ('1', '2'):
            with self.subTest(attempt=attempt), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / 'output'
                binding = f'{RUN}-{attempt}-{REVISION}'
                environment = {**stable_fixture()[1], 'GITHUB_RUN_ATTEMPT': attempt, 'PROTOTYPE': 'false',
                               'SONAR_BINDING': binding, 'GITHUB_OUTPUT': str(output)}
                result = self.run_guard(jobs['build-and-scan'], environment)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(output.read_text(), f'binding={binding}\n')
                result = self.run_guard(jobs['publish'], {**environment, 'BUILD_BINDING': binding,
                                                         'VERIFIED_ARTIFACT_ID': '42'})
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_publish_only_retry_rejects_an_earlier_gate_or_build_before_checkout(self):
        jobs = self.delivery_jobs()
        current = f'{RUN}-{ATTEMPT}-{REVISION}'
        previous = f'{RUN}-1-{REVISION}'
        env = {**stable_fixture()[1], 'PROTOTYPE': 'false', 'SONAR_BINDING': current,
               'BUILD_BINDING': current, 'VERIFIED_ARTIFACT_ID': '42'}
        for changes in ({'SONAR_BINDING': previous}, {'BUILD_BINDING': previous}, {'SONAR_BINDING': ''},
                        {'SONAR_BINDING': f'456-{ATTEMPT}-{REVISION}'}, {'VERIFIED_ARTIFACT_ID': ''},
                        {'VERIFIED_ARTIFACT_ID': '42,43'}, {'PROTOTYPE': 'true'},
                        {'GITHUB_WORKFLOW_REF': 'lorconksu/veyport/.github/workflows/ci.yml@' + REF}):
            with self.subTest(changes=changes):
                self.assertNotEqual(self.run_guard(jobs['publish'], {**env, **changes}).returncode, 0)

    def test_prototype_staging_keeps_its_existing_artifact_and_requires_no_sonar_binding(self):
        jobs = self.delivery_jobs()
        env = {**stable_fixture('workflow_dispatch')[1], 'PROTOTYPE': 'true', 'SONAR_BINDING': '',
               'GITHUB_REF': 'refs/heads/feature',
               'GITHUB_WORKFLOW_REF': 'lorconksu/veyport/.github/workflows/staging.yml@refs/heads/feature'}
        for job in ('build-and-scan', 'publish'):
            with self.subTest(job=job):
                self.assertEqual(self.run_guard(jobs[job], env).returncode, 0)
        self.assertIn("format('verified-delivery-v1-{0}-{1}', github.run_id, github.run_attempt)", jobs['build-and-scan'])
        self.assertIn("name: ${{ inputs.prototype && 'verified-delivery' || '' }}", jobs['publish'])
        self.assertIn("artifact-ids: ${{ !inputs.prototype && needs.build-and-scan.outputs.verified-artifact-id || '' }}",
                      jobs['publish'])
