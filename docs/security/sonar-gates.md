# Stable release Sonar gate

The automatic tag and dispatch job remains disabled. This gate does not
authorize a release. A release owner must separately authorize a stable tag
on a reviewed main revision or a dispatch on that exact stable tag.

## Configuration

Use the [trusted CI scanner](sonar-bridge.md) with the exact main-only
environment rule and a reviewed main tooling revision. The repository mode
stays `bridge`. The trusted workflow selects its internal
`stable-release-bridge` route only for the Release workflow on a stable tag.
Set `SSDF_AGE_RECIPIENT` to the reviewed public age recipient for evidence.

## Verification

Release checks the tag, main ancestry and approved Release, CI and Delivery
workflow bytes before calling CI. Its reusable CI call passes no named secrets.
The protected scanner verifies both signed archives for this attempt, scans
the immutable candidate branch and records the provider task. The consumer
verifies the technical analysis and a separate passing main quality gate at
that revision, rechecks the task, and stores encrypted evidence.

Delivery requires successful CI and the exact run, attempt and revision
returned by the verified Sonar job. Its publication step checks the build
binding again. A selective retry cannot reuse older evidence. A full rerun of
Release may publish artifacts and needs release authorization.

Run the release-helper tests and actionlint for local qualification. Fixture
tests do not create tags or dispatch Release. They cannot establish live
provider permissions or certify a real publication.
