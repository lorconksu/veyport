"""Verify that coverage, tests and scanners use the same reviewed source tree."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/ci.yml"
REVISION = "${{ github.event.pull_request.head.sha || github.sha }}"
SOURCE_JOBS = {
    "unit", "server-tests", "test", "integration", "smoke", "e2e",
    "sonarcloud-legacy", "secret-scan", "vulnerability-scan",
}


def source_jobs():
    text = WORKFLOW.read_text().split("\njobs:\n", 1)[1]
    starts = list(re.finditer(r"(?m)^  ([\w-]+):\n", text))
    return {match[1]: text[match.start():starts[index + 1].start() if index + 1 < len(starts) else len(text)]
            for index, match in enumerate(starts)}


def guard(block):
    matches = re.findall(
        r"      - name: Verify checked-out source revision\n"
        r"        shell: bash\n        env:\n          EXPECTED_SOURCE_SHA: ([^\n]+)\n"
        r"        run: \|\n((?:          [^\n]*\n)+)", block)
    if len(matches) != 1 or matches[0][0] != REVISION:
        raise AssertionError("Each source job must guard the same reviewed revision")
    return "".join(line[10:] + "\n" for line in matches[0][1].splitlines())


class CISourceIdentity(unittest.TestCase):
    def test_retired_scanner_has_no_job_artifact_or_dependent_requirement(self):
        workflow = WORKFLOW.read_text()
        jobs = source_jobs()
        self.assertNotIn('sast', set(jobs))
        self.assertNotIn('semgrep', workflow.lower())
        self.assertNotIn('semgrep-results', workflow)
        self.assertIn('if: false &&', jobs['auto-release'])
        self.assertNotRegex(jobs['auto-release'], r'needs:.*\bsast\b')
        self.assertIn('sonarcloud', jobs['auto-release'])
        # Retiring a producer does not remove historical evidence decoding or
        # alter the active CodeQL/Sonar source-assessment contract.
        import ci_evidence
        import ci_evidence_crypto
        import scan_contract
        self.assertIn('sast', ci_evidence.JOBS)
        self.assertIn('sast', ci_evidence_crypto.JOBS)
        self.assertEqual(scan_contract.SAST_SCANNERS, ('codeql', 'sonar'))

    def test_every_source_job_pins_and_guards_before_consuming_source(self):
        jobs = source_jobs()
        self.assertEqual(set(jobs), SOURCE_JOBS | {"auto-release", "sonar-coverage-attestation", "sonarcloud"})
        for name in SOURCE_JOBS:
            with self.subTest(job=name):
                block = jobs[name]
                self.assertEqual(block.count("uses: actions/checkout@"), 2 if name == "sonarcloud-legacy" else 1)
                checkout = re.search(r"      - uses: actions/checkout@[^\n]+\n"
                                     r"        with:\n          ref: ([^\n]+)\n"
                                     r"(?:          [^\n]+\n)*", block)
                self.assertIsNotNone(checkout)
                self.assertEqual(checkout[1], REVISION)
                if name == "sonarcloud-legacy":
                    self.assertIn("          path: candidate-source\n", checkout[0])
                    self.assertIn("        working-directory: candidate-source\n", block)
                    trusted = re.findall(r"          ref: ([^\n]+)\n          path: trusted-bootstrap\n          persist-credentials: false\n", block)
                    self.assertEqual(trusted, ["da509180b0de5725a5059e9aa031f22d39aa5856"])
                self.assertTrue(block[checkout.end():].startswith("      - name: Verify checked-out source revision\n"))
                guard(block)
        self.assertIn("-Dsonar.scm.revision=" + REVISION, jobs["sonarcloud-legacy"])
    def test_automatic_publication_is_held_for_every_trigger(self):
        # Pin the leading literal false: the conjunction is false for every
        # event/ref, including push, PR, workflow_call and workflow_dispatch.
        # Preserve the prerequisites and original tag/dispatch flow for the
        # separately reviewed restoration; all source jobs still run above.
        jobs = source_jobs()
        self.assertIn("    needs: [integration, smoke, e2e, sonarcloud, secret-scan, vulnerability-scan]\n",
                      jobs["auto-release"])
        self.assertNotIn("EXPECTED_SOURCE_SHA", jobs["auto-release"])
        self.assertNotIn("          ref:", jobs["auto-release"])
        self.assertEqual(re.findall(r"(?m)^    if: (.+)$", jobs["auto-release"]),
                         ["false && github.event_name == 'push' && github.ref == 'refs/heads/main'"])
        self.assertIn("docs/security/approval-bootstrap.md", jobs["auto-release"])

    def test_actual_merge_tree_is_refused_and_exact_pr_or_push_head_is_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)

            def git(*args):
                return subprocess.check_output(["git", *args], cwd=repo, env=env, text=True, stderr=subprocess.DEVNULL).strip()

            git("init", "-b", "main")
            git("config", "user.name", "CI source guard test")
            git("config", "user.email", "ci-guard@example.invalid")
            (repo / "base").write_text("initial base")
            git("add", ".")
            git("commit", "-m", "base")
            git("checkout", "-b", "feature")
            (repo / "feature").write_text("reviewed head")
            git("add", ".")
            git("commit", "-m", "feature")
            head = git("rev-parse", "HEAD")
            git("checkout", "main")
            (repo / "base").write_text("changed base")
            git("add", ".")
            git("commit", "-m", "base moved")
            git("merge", "--no-ff", "feature", "-m", "synthetic PR merge")
            merge = git("rev-parse", "HEAD")
            self.assertNotEqual(merge, head)
            for name in SOURCE_JOBS:
                with self.subTest(job=name, event="PR merge checkout"):
                    result = subprocess.run(["bash", "-c", guard(source_jobs()[name])], cwd=repo,
                                            env=dict(env, EXPECTED_SOURCE_SHA=head), capture_output=True)
                    self.assertNotEqual(result.returncode, 0)
                with self.subTest(job=name, event="non-PR push SHA fallback"):
                    result = subprocess.run(["bash", "-c", guard(source_jobs()[name])], cwd=repo,
                                            env=dict(env, EXPECTED_SOURCE_SHA=merge), capture_output=True)
                    self.assertEqual(result.returncode, 0)
            git("checkout", "--detach", head)
            for name in SOURCE_JOBS:
                with self.subTest(job=name, event="exact PR head"):
                    result = subprocess.run(["bash", "-c", guard(source_jobs()[name])], cwd=repo,
                                            env=dict(env, EXPECTED_SOURCE_SHA=head), capture_output=True)
                    self.assertEqual(result.returncode, 0)

    def test_missing_or_malformed_expected_revision_fails_without_evaluation(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            sentinel = folder / "unexpected-evaluation"
            for value in (None, "", "a" * 39, "A" * 40, "$(touch unexpected-evaluation)"):
                env = dict(os.environ)
                env.pop("EXPECTED_SOURCE_SHA", None)
                if value is not None:
                    env["EXPECTED_SOURCE_SHA"] = value
                with self.subTest(value=value):
                    result = subprocess.run(["bash", "-c", guard(source_jobs()["sonarcloud-legacy"])],
                                            cwd=folder, env=env, capture_output=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(sentinel.exists())


if __name__ == "__main__":
    unittest.main()
