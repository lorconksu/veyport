"""Exercise the stable release workflow's fail-closed shell boundaries."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import urllib.request

from test_ci_source_identity import WORKFLOW, source_jobs


REVISION = "a" * 40
PIN = "b" * 40
REF = "refs/tags/v2.0.58"
REPOSITORY = "lorconksu/veyport"
PROFILE = "e707b1213f1b2c0b1fd0375b175a0f625338d6dd448a9b84a03d817ff9811b5e"
RUN = {"GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "2", "GITHUB_SHA": REVISION}
BINDING = "123-2-" + REVISION
WORKFLOWS = (".github/workflows/release.yml", ".github/workflows/ci.yml", ".github/workflows/delivery.yml")
STABLE = {
    "GITHUB_REPOSITORY": REPOSITORY,
    "GITHUB_REF": REF,
    "GITHUB_EVENT_NAME": "push",
    "GITHUB_WORKFLOW_REF": f"{REPOSITORY}/.github/workflows/release.yml@{REF}",
    "STABLE_SONAR_REQUIRED": "true",
    "LEGACY_RESULT": "skipped",
    "SIGNING_RESULT": "success",
    "SONAR_CREDENTIAL_MODE": "stable-release-bridge",
    "SONAR_BRIDGE_TOOLING_REVISION": PIN,
    "AGE_RECIPIENT": "age1" + "a" * 58,
}


def workflow_step(job, name):
    marker = "      - name: " + name + "\n"
    if marker not in job:
        raise AssertionError(f"Workflow step is missing: {name}")
    return re.split(r"(?m)^ {0,7}\S", job.split(marker, 1)[1], maxsplit=1)[0]


def run_step(job, name, environment):
    step = workflow_step(job, name)
    script = step.split("        run: |\n", 1)[1]
    script = "\n".join(line[10:] for line in script.splitlines())
    return subprocess.run(["bash", "-c", script], env={**os.environ, **environment}, capture_output=True)


class StableSonarConsumerTests(unittest.TestCase):
    def invoke_identity(self, output, changes=None, responses=None):
        workflow = WORKFLOW.with_name("release.yml").read_text()
        identity = workflow.split("  identity:\n", 1)[1].split("  required-ci:\n", 1)[0]
        self.assertNotIn("actions/checkout", identity)
        self.assertIn("permissions:\n      contents: read\n", identity)
        step = workflow_step(identity, "Require exact stable release tag")
        script = step.split("python3 -I -S - <<'PY'\n", 1)[1].split("          PY\n", 1)[0]
        script = "\n".join(line[10:] for line in script.splitlines())
        env = {**STABLE, **RUN, "GITHUB_REF_NAME": "v2.0.58", "GITHUB_REF_TYPE": "tag",
               "GITHUB_WORKFLOW_SHA": REVISION, "GITHUB_REPOSITORY_ID": "1188082218",
               "RUNNER_ENVIRONMENT": "github-hosted", "GITHUB_OUTPUT": str(output), "GITHUB_TOKEN": "fixture"}
        data = {path: path.encode() for path in WORKFLOWS}
        registry = {"schema": 2, "authority": "approved-workflow-and-producer-source-bytes/v2",
                    "workflow_sha256": {path: hashlib.sha256(raw).hexdigest() for path, raw in data.items()}}
        registry_path = "scripts/release/sonar-approved-workflows.json"

        def contents(path, raw):
            return {"path": path, "type": "file", "encoding": "base64", "size": len(raw),
                    "content": base64.b64encode(raw).decode()}

        fixtures = {f"contents/{path}?ref={REVISION}": contents(path, raw) for path, raw in data.items()}
        fixtures.update({f"contents/{registry_path}?ref={PIN}": contents(registry_path, json.dumps(registry).encode()),
                         "commits/refs%2Ftags%2Fv2.0.58": {"sha": REVISION},
                         f"compare/{PIN}...main?per_page=1": {"status": "ahead", "merge_base_commit": {"sha": PIN}},
                         f"compare/{REVISION}...main?per_page=1": {"status": "ahead", "merge_base_commit": {"sha": REVISION}}})
        fixtures.update(responses or {})
        calls = []

        class FixtureOpener:
            def open(self, request, timeout):
                prefix = f"https://api.github.com/repos/{REPOSITORY}/"
                if not request.full_url.startswith(prefix) or request.get_method() != "GET" or timeout != 20:
                    raise AssertionError("Unexpected Release identity request")
                endpoint = request.full_url.removeprefix(prefix)
                calls.append(endpoint)
                if endpoint not in fixtures:
                    raise AssertionError("Unexpected Release identity endpoint")
                value = fixtures[endpoint]
                if isinstance(value, list):
                    value = value.pop(0)
                return io.BytesIO(value if isinstance(value, bytes) else json.dumps(value).encode())

        with patch.dict(os.environ, {**env, **(changes or {})}, clear=True), \
                patch.object(urllib.request, "build_opener", return_value=FixtureOpener()):
            exec(compile(script, "<release-identity>", "exec"), {})
        return calls

    def test_release_admits_verified_main_tag_before_checking_out_any_source(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            for event in ("push", "workflow_dispatch"):
                with self.subTest(event=event):
                    output.unlink(missing_ok=True)
                    calls = self.invoke_identity(output, changes={"GITHUB_EVENT_NAME": event})
                    self.assertEqual(output.read_text(), "version=2.0.58\n")
                    self.assertEqual(calls[-1], "commits/refs%2Ftags%2Fv2.0.58")
                    for path in WORKFLOWS:
                        self.assertIn(f"contents/{path}?ref={REVISION}", calls)

    def test_release_refuses_unreviewed_main_ref_pin_or_workflow(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            for changes, responses in (
                ({"GITHUB_REF_NAME": "v02.0.58", "GITHUB_REF": "refs/tags/v02.0.58",
                  "GITHUB_WORKFLOW_REF": f"{REPOSITORY}/.github/workflows/release.yml@refs/tags/v02.0.58"}, {}),
                ({"GITHUB_WORKFLOW_SHA": "b" * 40}, {}),
                ({"SONAR_CREDENTIAL_MODE": "bridge"}, {}),
                ({"SONAR_BRIDGE_TOOLING_REVISION": "main"}, {}),
                ({"AGE_RECIPIENT": ""}, {}),
                ({}, {"commits/refs%2Ftags%2Fv2.0.58": {"sha": "b" * 40}}),
                ({}, {"commits/refs%2Ftags%2Fv2.0.58": [{"sha": REVISION}, {"sha": "b" * 40}]}),
                ({}, {f"compare/{REVISION}...main?per_page=1": {"status": "diverged", "merge_base_commit": {"sha": "c" * 40}}}),
                ({}, {f"compare/{PIN}...main?per_page=1": {"status": "behind", "merge_base_commit": {"sha": "c" * 40}}}),
                ({}, {f"contents/{WORKFLOWS[1]}?ref={REVISION}": b'{"type":"file","type":"file"}'}),
                ({}, {f"contents/{WORKFLOWS[1]}?ref={REVISION}": b"x" * ((2 << 20) + 1)}),
                ({}, {f"contents/{WORKFLOWS[1]}?ref={REVISION}": {"path": WORKFLOWS[1], "type": "file", "encoding": "base64", "size": 1, "content": "eA=="}}),
            ):
                with self.subTest(changes=changes, endpoints=tuple(responses)):
                    with self.assertRaises(SystemExit):
                        self.invoke_identity(output, changes, responses)
                    self.assertFalse(output.exists())

    def test_stable_tag_never_targets_the_legacy_environment_and_delivery_requires_verify_job(self):
        jobs = source_jobs()
        credentialed = {name for name, job in jobs.items() if 'environment: ssdf-sonar-scan' in job}
        self.assertEqual(credentialed, {"sonarcloud-legacy"})
        self.assertIn("!inputs.stable_sonar_required && !startsWith(github.ref, 'refs/tags/v')",
                      jobs["sonarcloud-legacy"])
        self.assertNotIn("SONAR_TOKEN", jobs["sonarcloud"])
        self.assertNotIn("SonarSource/sonarqube-scan-action", jobs["sonarcloud"])
        release = WORKFLOW.with_name("release.yml").read_text()
        required_ci = release.split("  required-ci:\n", 1)[1].split("  verify-sonar:\n", 1)[0]
        self.assertIn("stable_sonar_required: true", required_ci)
        self.assertNotIn("secrets:", required_ci)
        self.assertNotRegex(required_ci, r"(?m)^      (actions|contents): write$")
        for name in ("smoke", "e2e"):
            login = workflow_step(jobs[name], "Log in to Docker Hub")
            self.assertIn("if: ${{ !inputs.stable_sonar_required }}", login)
        delivery = release.split("  delivery:\n", 1)[1]
        self.assertIn("    needs: [identity, required-ci, verify-sonar]\n", delivery)
        self.assertIn("stable_sonar_binding: ${{ needs.required-ci.outputs.stable_sonar_binding }}", delivery)

    def test_only_exact_release_push_and_dispatch_enter_stable_consumer(self):
        job = source_jobs()["sonarcloud"]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            env = {**STABLE, "GITHUB_OUTPUT": str(output)}
            for event in ("push", "workflow_dispatch"):
                with self.subTest(event=event):
                    output.unlink(missing_ok=True)
                    result = run_step(job, "Require the selected Sonar path", {**env, "GITHUB_EVENT_NAME": event})
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(output.read_text(), "stable=true\n")
            for overrides in (
                {"STABLE_SONAR_REQUIRED": "false"},
                {"GITHUB_EVENT_NAME": "pull_request"},
                {"GITHUB_WORKFLOW_REF": f"{REPOSITORY}/.github/workflows/staging.yml@{REF}"},
                {"GITHUB_REF": "refs/heads/main", "GITHUB_WORKFLOW_REF": f"{REPOSITORY}/.github/workflows/release.yml@refs/heads/main"},
                {"GITHUB_REF": "refs/tags/v2.0.58-beta", "GITHUB_WORKFLOW_REF": f"{REPOSITORY}/.github/workflows/release.yml@refs/tags/v2.0.58-beta"},
                {"GITHUB_REF": "refs/tags/v02.0.58", "GITHUB_WORKFLOW_REF": f"{REPOSITORY}/.github/workflows/release.yml@refs/tags/v02.0.58"},
                {"GITHUB_REPOSITORY": "untrusted/fork"},
                {"LEGACY_RESULT": "success"},
                {"SIGNING_RESULT": "skipped"},
                {"SIGNING_RESULT": "failure"},
                {"SONAR_CREDENTIAL_MODE": "bridge"},
                {"SONAR_CREDENTIAL_MODE": ""},
                {"SONAR_BRIDGE_TOOLING_REVISION": "main"},
                {"AGE_RECIPIENT": ""},
                {"AGE_RECIPIENT": "age1unusable"},
            ):
                with self.subTest(overrides=overrides):
                    output.unlink(missing_ok=True)
                    result = run_step(job, "Require the selected Sonar path", {**env, **overrides})
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(output.exists())

    def test_nonrelease_required_check_requires_actual_legacy_success(self):
        job = source_jobs()["sonarcloud"]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            for ref in ("refs/heads/main", "refs/pull/123/merge", "refs/heads/prototype",
                        "refs/tags/prototype-application-access.1"):
                for result in ("success", "failure", "cancelled", "skipped"):
                    with self.subTest(ref=ref, result=result):
                        env = {**STABLE, "GITHUB_OUTPUT": str(output), "GITHUB_REF": ref,
                               "STABLE_SONAR_REQUIRED": "false", "LEGACY_RESULT": result}
                        check = run_step(job, "Require the selected Sonar path", env)
                        self.assertEqual(check.returncode == 0, result == "success")
                        self.assertFalse(output.exists())

    def test_task_reconstruction_requires_exact_successful_stable_descriptor_fields(self):
        job = source_jobs()["sonarcloud"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = root / "sonar-capture/report-task.txt"
            env = {
                "RUNNER_TEMP": str(root), "EXPECTED_SOURCE_SHA": REVISION,
                "BRIDGE_TASK": "candidate-task_1", "BRIDGE_STATUS": "success",
                "BRIDGE_ARGS": "-Dsonar.branch.name=release-ssdf-candidate-" + REVISION,
                "BRIDGE_GATE": "-Dsonar.branch.name=main", "BRIDGE_GATE_WAIT": "false",
                "BRIDGE_PROFILE": PROFILE,
            }
            for overrides in (
                {"BRIDGE_STATUS": "failure"}, {"BRIDGE_STATUS": "cancelled"},
                {"BRIDGE_TASK": ""}, {"BRIDGE_TASK": "task\nceTaskId=other"},
                {"BRIDGE_ARGS": "-Dsonar.branch.name=release-ssdf-candidate-" + "c" * 40},
                {"BRIDGE_GATE": "-Dsonar.branch.name=another-branch"}, {"BRIDGE_GATE_WAIT": "true"},
                {"BRIDGE_PROFILE": "a" * 64},
            ):
                with self.subTest(overrides=overrides):
                    result = run_step(job, "Reconstruct exact stable scanner identity", {**env, **overrides})
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(report.exists())
            result = run_step(job, "Reconstruct exact stable scanner identity", env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(report.read_text(), "serverUrl=https://sonarcloud.io\nprojectKey=lorconksu_veyport\nceTaskId=candidate-task_1\n")

    def test_explicit_verdict_requires_provider_capture_readback_and_encrypted_upload(self):
        job = source_jobs()["sonarcloud"]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            env = {**RUN, "GITHUB_OUTPUT": str(output), "PROVIDER_RESULT": "success",
                   "READBACK_RESULT": "success", "TRANSFER_RESULT": "success"}
            for step in ("PROVIDER_RESULT", "READBACK_RESULT", "TRANSFER_RESULT"):
                for result in ("", "skipped", "failure", "cancelled"):
                    with self.subTest(step=step, result=result):
                        response = run_step(job, "Record verified stable Sonar quality gate", {**env, step: result})
                        self.assertNotEqual(response.returncode, 0)
                        self.assertFalse(output.exists())
            response = run_step(job, "Record verified stable Sonar quality gate", env)
            self.assertEqual(response.returncode, 0, response.stderr)
            self.assertEqual(output.read_text(), f"stable_sonar_binding={BINDING}\n")

    def test_verdict_without_exact_runtime_identity_does_not_supply_a_binding(self):
        job = source_jobs()["sonarcloud"]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            env = {**RUN, "GITHUB_OUTPUT": str(output), "PROVIDER_RESULT": "success",
                   "READBACK_RESULT": "success", "TRANSFER_RESULT": "success"}
            for key, value in (("GITHUB_RUN_ID", ""), ("GITHUB_RUN_ATTEMPT", "0"), ("GITHUB_SHA", "main")):
                with self.subTest(key=key):
                    result = run_step(job, "Record verified stable Sonar quality gate", {**env, key: value})
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(output.exists())

    def test_release_rejects_missing_or_negative_reusable_ci_verdict(self):
        release = WORKFLOW.with_name("release.yml").read_text()
        for result, binding, accepted in (
            ("success", BINDING, True), ("success", "", False), ("success", "true", False),
            ("success", "123-1-" + REVISION, False), ("success", "124-2-" + REVISION, False),
            ("success", "123-2-" + "b" * 40, False),
            ("failure", BINDING, False), ("cancelled", BINDING, False), ("skipped", BINDING, False),
        ):
            with self.subTest(result=result, binding=binding):
                response = run_step(release, "Require verified stable Sonar quality gate",
                                    {**RUN, "CI_RESULT": result, "SONAR_BINDING": binding})
                self.assertEqual(response.returncode == 0, accepted)


if __name__ == "__main__":
    unittest.main()
