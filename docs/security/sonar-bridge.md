# Trusted Sonar scans for CI

The required GitHub Actions check remains `sonarcloud`. Direct CI runs on
same-repository pull requests into main and pushes to main can use the bridge.
Forks and prototype builds cannot use this gate. The [stable gate](sonar-gates.md) separately checks Release.
Automatic publication remains on hold.

## How the check works

CI tests the PR head and uploads two coverage archives per run attempt. A fresh
job signs their identities without checking out source. The workflow from main
checks the signed workflow revision, PR merge parents, uploaded bytes, job logs
and approved producer files. Coverage contents still come from candidate tests.

Only the scanner step of the bridge receives the environment token in bridge
mode. It reads candidate files as data and waits for the Sonar quality gate.
The required CI job checks the trusted workflow, task, source, attempt, scanner
step, final job and run outcomes, and the PR or main analysis context.

## Enable and recover

1. Keep the environment restricted to main with reviewer approval while
   qualifying the workflow. Keep the token exclusively in that environment.
   With the mode unset, CI uses the supervised scanner.
2. After the reviewed changes land, pin `SONAR_BRIDGE_TOOLING_REVISION` to
   the full merge SHA on main. Let supervised CI finish before setting `SONAR_CREDENTIAL_MODE` to `bridge`.
   Start a fresh CI run. Confirm a trusted main workflow performs intake and
   only its scan job requests the environment.
3. Verify the result on a real same-repository PR. Before removing the reviewer
   requirement, inspect pending deployments and confirm that main is still the
   only deployment branch. Keep every required branch check in place.
4. For a failed or interrupted scan, inspect both runs and rerun **all jobs**
   of the source CI. A new attempt needs fresh coverage and signatures. An
   existing claim prevents resubmission on the same attempt. GitHub can
   briefly queue a running workflow between jobs and emit additional
   in-progress events. Intake waits through queue transitions and skips
   duplicate events when a trusted claim already exists. Only the original
   successful scanner result can satisfy the check.
5. To roll back, restore reviewer protection first, then unset the mode and
   start fresh supervised CI. Keep main-only access in place. Changes to
   pinned workflow or producer bytes need separate supervised review and
   a new main tooling pin. Editing the registry in a PR cannot authorize itself.
