"""Exercise the stable release workflow's fail-closed shell boundaries."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from test_ci_source_identity import WORKFLOW, source_jobs


REVISION = "a" * 40
PIN = "b" * 40
REF = "refs/tags/v2.0.58"
REPOSITORY = "lorconksu/veyport"
PROFILE = "e707b1213f1b2c0b1fd0375b175a0f625338d6dd448a9b84a03d817ff9811b5e"
RUN = {"GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "2", "GITHUB_SHA": REVISION}
BINDING = "123-2-" + REVISION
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
        self.assertNotIn("SONAR_TOKEN", required_ci)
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
