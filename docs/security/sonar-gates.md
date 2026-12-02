# Sonar gates in CI and Release

Keep the `ssdf-sonar-scan` environment in **Selected branches and tags** mode
with the exact `main` branch rule at rest. Keep its required reviewer and store
the Sonar analysis credential in that environment. [GitHub environment rules](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments#deployment-branches-and-tags)

## Owner-supervised PR and prototype scans

1. Review the exact source and workflow revision. For a same-repository PR
   against `main`, temporarily add the exact `refs/pull/<number>/merge` rule
   with type **Branch**. For an authorized **Staging Build** prototype dispatch,
   temporarily add the exact feature branch name with type **Branch**. Its
   dispatch revision must match the head of one open same-repository PR to
   `main`. Use the dispatch branch for the rule. `prototype_tag` names the
   output tag.
2. Wait for `test` and `integration` to succeed. On the intended Actions run,
   confirm the ref, source SHA, run attempt, and the pending `sonarcloud-legacy`
   job (`required-ci / sonarcloud-legacy` in Staging Build). Approve only that
   job's pending `ssdf-sonar-scan` deployment once those identities match.
   The `sonarcloud` check reports the scan result. [Reviewing deployments in GitHub Actions](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/review-deployments)
3. As soon as the approved job starts, remove the temporary rule and verify
   the policy lists only the exact `main` branch. Monitor the scan through
   completion. If the approved job fails to start or the run is abandoned,
   remove the temporary rule and verify the same policy before closing out.

## Stable Release activation

The repository owner alone creates `v` release tags and selects the reviewed
main revision. That procedure relies on control of who can publish release refs
and modify their workflows. GitHub runs the workflow defined at the selected
ref, so in-workflow validation assumes the release workflow itself is trusted.
[GitHub workflow event refs](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_dispatch)

After reviewing the landed bridge controls, workflow and producer digests,
set `SONAR_BRIDGE_TOOLING_REVISION` to the reviewed commit on `main` and
`SSDF_AGE_RECIPIENT` to the reviewed public age recipient. Enable
`SONAR_CREDENTIAL_MODE=stable-release-bridge` only under the owner's
qualification decision. Keep the environment policy on `main` and review the
default-main **Trusted Sonar Bridge** scan for the exact Release run and attempt.

Before reusable CI starts, Release verifies the exact tag resolution, main
ancestry and approved workflow bytes with a read-only token. Stable CI receives
no named credentials. Release requires signed coverage and a verified Sonar
result for that same run, attempt, and source SHA before delivery. Use a full
rerun to produce fresh evidence after a failure. The owner separately authorizes
stable tag creation and publication. The [automatic tagging hold](approval-bootstrap.md#publication-hold-and-restoration)
remains in place.
