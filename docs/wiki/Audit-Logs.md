# Audit Logs

## What Are Audit Logs?

Veyport stores security and operational events in the Hub's local database.
The Hub applies configured retention and integrity checks. Preserve regular
backups separately to protect the log against loss of the Hub host.

Admins and auditors with **audit.read** can review, export, filter, and flag
events. Administrators manage retention and detection thresholds.

---

## Viewing the Audit Log

Navigate to **Audit Logs** in the sidebar.

![Audit Logs](screenshots/audit-logs.png)

Each entry shows:

- **When** - the date and time of the action
- **Who** - the username of the person who performed the action (or "System" for automated actions)
- **Action** - what was done (see action types below)
- **Target** - the resource that was affected (e.g. a username or server name)
- **Details** - any additional context
- **IP Address** - the IP address the request came from

At the top of the page you will also see summary cards for:

- **System health** - whether the audit pipeline is healthy or degraded
- **Retention** - the current retention window
- **Last review** - the most recent recorded audit review

If the system detects unusual patterns, an **Active Detections** panel appears above the log table.

---

## Filtering the Log

Use the filters at the top of the page to narrow down the log:

- **Date range** - Show entries between a start and end date/time
- **User** - Filter to actions by a specific user
- **Action type** - Filter to a specific category of action (e.g. `user.*`, `server.*`, `file.*`, `terminal.*`)

You can combine filters. Click **Clear** to reset them.

You can also save the current filter set for reuse later. Saved filters appear in the workflow panel and can be re-applied with one click.

---

## Pagination

The audit log displays entries in pages. Use the navigation controls at the bottom of the log table to move between pages:

- **Previous / Next** - Move one page forward or back
- **Page indicator** - Shows which page you are on and the total number of pages

The log is sorted with the most recent entries first. Filters are preserved as you navigate between pages.

## Execution investigation

The **Execution investigation** panel on **Audit Logs** lists command history.
Filter by actor, node, prepared OS username, policy version, process state, or
evidence state. The Veyport actor can differ from the operating system account.
If preparation failed, the OS identity is unavailable. A prepared UID of
`0` indicates root.

Use the execution ID, timestamps, and command hash to correlate a run with
other activity. The panel shows process outcome separately from audit state.
For example, `outcome_unknown` means the Hub cannot establish the command's
result. An evidence state of `completion_unconfirmed` means the Hub could not
confirm the completion record. Check the node before retrying a command with
side effects. History excludes command contents, stdin, and remote output.
See [[API Reference]].

---

## Export, Review, and Flag Workflow

The Audit Logs page also supports a lightweight review workflow:

- **Export** - download the currently filtered audit set as JSON with an export manifest
- **Record Review Completion** - store a review note and timestamp for the current filtered view
- **Saved Filters** - keep commonly used filter combinations for later reviews
- **Flagged Events** - attach notes to suspicious entries or filtered result sets

Administrators can run retention cleanup. Each run examines at most 1,024 indexed candidates,
releasing SQLite's writer lock after each group of at most 256. Large backlogs
need repeated runs. The reported deletion count describes that run; zero can
mean its candidate window contained only retained recovery provenance. The Hub
keeps a continuation cursor in memory so subsequent runs advance past those
rows, including as the cutoff moves forward. Every eighth run assigns one of
the four bounded batches to a separate forward-moving rescan. That rescan
revisits recovery provenance that has since expired without rewinding or
starving the main cleanup sweep. Each cursor restarts after reaching the end;
a Hub restart also begins new sweeps.
Cutoffs compare exact instants, including offsets and subsecond timestamps.
Unexpired recovery grants retain their audit provenance until completion or
expiry; malformed provenance expiry is retained for review.

---

## Reading the Audit Log

Here is a worked example showing how you can trace a server onboarding through the audit log. When an admin adds a server called "web-prod-01" and the agent is installed, you will see these entries in chronological order:

1. **`server.created`** - The admin created the server record in the Hub. The target field shows the server name ("web-prod-01") and the details include any labels that were set.
2. **`server.registered`** - The agent ran the install command on the target machine and completed registration with the Hub. The details show the hostname, IP address, and OS detected by the agent.
3. **`server.connected`** - The agent established a live gRPC connection to the Hub. From this point, the server shows as "Online" on the Fleet Dashboard.

By filtering the audit log to `server.*` actions and a specific date range, you can reconstruct the full lifecycle of any server in your fleet - from creation through registration, connection, disconnection, and eventual unregistration.

---

## Understanding Action Types

Actions follow a `resource.action` naming pattern.

### User actions

| Action | What it means |
|--------|--------------|
| `user.login` | A user successfully logged in |
| `user.login_failed` | A login attempt failed (wrong password) |
| `user.login_totp_failed` | Password was correct but the TOTP code was wrong |
| `user.registered` | The initial admin account was created |
| `user.totp_setup` | A user started the TOTP setup process |
| `user.totp_enabled` | A user successfully enabled TOTP (confirmed their code) |
| `user.totp_disabled` | An admin disabled TOTP for a user |
| `user.totp_reset` | TOTP was reset via the CLI break-glass command |
| `user.created` | An admin created a new user account |
| `user.password_changed` | A user changed a password, including completion of a temporary-password recovery |
| `user.password_reset` | An admin reset an ordinary local account's password; audit details never include the temporary password |
| `user.password_reuse_rejected` | A password change was rejected because it reused a previous password |
| `user.role_updated` | An admin changed a user's role |
| `user.deleted` | An admin deleted a user account |
| `user.locked` | An account was locked after too many consecutive failed sign-in attempts (system actor; detail includes the failure threshold, source IP, and lock expiry) |
| `user.disabled` | An admin disabled a user account (detail includes the number of API tokens revoked as a side effect) |
| `user.enabled` | An admin re-enabled a disabled user account |
| `user.reactivated` | An admin requested dormancy reactivation (detail records whether the dormancy state changed; the audit outcome records success or refusal) |
| `user.unlocked` | An admin cleared a locked account's lock and failure count before it expired on its own (detail `was_locked` records whether the account was actually locked at the time) |
| `user.dormancy_exempt_set` | An admin marked an administrator account "never dormant" |
| `user.dormancy_exempt_cleared` | An admin removed the dormancy exemption from an administrator account, or it was removed automatically because the account's role changed away from admin (detail `role changed` in that case) |
| `session.created` | A web or CLI sign-in completed and a server-side session record was created (detail includes the session id and kind) |
| `session.revoked` | A session (or an SSH/web-terminal shell) was ended before it expired on its own - detail `reason` is one of `revoked_admin` (an admin ended it), `revoked_self` (the owner ended it themselves), `revoked_disable` (a side effect of disabling the account), or `logout` (the owner signed out normally) |
| `session.expired` | A session's next use was refused because a limit was reached - detail `reason` is `idle` or `absolute` (system actor; recorded once, on first detection, not on every subsequent refused attempt) |

When a sign-in attempt is refused because the account is currently locked, it produces a
`user.login_failed` entry with detail `account locked` and a failure outcome, rather than the
usual wrong-password detail. This entry does not change the account's failure count. The same
pattern covers the two other account-lifecycle refusals introduced in feature 008: a disabled or
dormant account refused at sign-in produces `user.login_failed` with detail `account disabled` or
`account dormant`, again as a failure outcome that does not touch the failure count. The
equivalent refusals at the SSH gateway are `ssh.cert_issue_refused` (certificate issuance) and
`ssh.session_refused` (an established certificate, but the shell itself refused), both carrying
the same `account disabled` / `account dormant` reason - see [[SSH Gateway]] and
[[API Reference]].

### Server actions

| Action | What it means |
|--------|--------------|
| `server.created` | An admin added a new server record |
| `server.updated` | An admin edited a server's name or labels |
| `server.deleted` | An admin deleted a server record |
| `server.batch_deleted` | An admin deleted multiple server records in one operation |
| `server.registered` | An agent ran the install command and registered with the Hub |
| `server.registration_failed` | An agent attempted registration with an invalid or expired token |
| `server.connected` | An agent established a live gRPC connection to the Hub |
| `server.disconnected` | An agent's gRPC connection to the Hub dropped |
| `server.unregistered` | An admin unregistered a server - cleanup sent to the agent (if online), then record deleted from the Hub database |

### File actions

| Action | What it means |
|--------|--------------|
| `file.read` | A user viewed or downloaded a file via the file browser |
| `file.uploaded` | A user uploaded a file to a server via the Dropzone |

### Path access actions

| Action | What it means |
|--------|--------------|
| `path.granted` | An admin granted a user access to a filesystem path on a server |
| `path.revoked` | An admin revoked a user's access to a filesystem path on a server |

### Log actions

| Action | What it means |
|--------|--------------|
| `log.tail_started` | A user started a live log tail session on a server |

### Terminal actions

| Action | What it means |
|--------|--------------|
| `terminal.opened` | A user opened a browser terminal session on a server |
| `terminal.closed` | A browser terminal session ended or was cleaned up |

### SSH Gateway actions

| Action | What it means |
|--------|--------------|
| `ssh.cert_issued` | A user's `vey ssh-cert` request produced a signed SSH certificate |
| `ssh.cert_issue_refused` | Certificate issuance was refused (account disabled/dormant, or an API token attempted an interactive-only route) |
| `ssh.session_opened` | An SSH gateway shell was established |
| `ssh.session_closed` | An SSH gateway shell ended - normally (the user disconnected) or, as of feature 009, with detail `reason=forced` when an administrator ended it directly, ended it via **Log out everywhere**, ended it via the user's own **Sign out other sessions**, or disabled the account (see [[Settings]] and [[SSH Gateway]]) |
| `ssh.session_refused` | An established certificate connected, but the shell itself was refused (account disabled/dormant, or no terminal permission) |

### SSH command actions

| Action | What it means |
|--------|--------------|
| `execution.submitted` | The Hub accepted a command for preparation. |
| `execution.prepared` | The agent resolved the operating system identity. |
| `execution.dispatched` | The Hub began dispatch. The process may still fail to start. |
| `execution.finished` | The Hub recorded a final state. Check the process result for failure or an unknown outcome. |

### API token actions

| Action | What it means |
|--------|--------------|
| `api_token.created` | A CLI-created API token was created |
| `api_token.revoked` | A CLI-created API token was revoked |

### Agent re-enrollment actions

| Action | What it means |
|--------|--------------|
| `agent.reenroll_requested` | A node phoned home with an expired certificate and requested re-enrollment |
| `agent.reenroll_approved` | An admin approved the re-enrollment request (records the admin's user ID and IP) |
| `agent.reenroll_denied` | An admin denied the re-enrollment request |
| `agent.clone_suspected` | A re-enrollment request tripped a clone-anomaly flag (DMI UUID changed or original node still online) |

### Configuration actions

| Action | What it means |
|--------|--------------|
| `ldap.config_updated` | An admin saved LDAP directory settings from the Directory tab (the change summary never includes the bind password) |

### Audit review and administration actions

| Action | What it means |
|--------|--------------|
| `audit.exported` | An admin or auditor exported audit entries |
| `audit.review_completed` | An admin or auditor recorded audit review completion |
| `audit.filter_saved` | An admin or auditor saved an audit filter |
| `audit.filter_deleted` | An admin or auditor deleted a saved audit filter |
| `audit.retention_updated` | An admin changed audit retention or detection settings |
| `audit.retention_executed` | An admin ran audit retention cleanup |
| `audit.flag_created` | An admin or auditor flagged an audit event or filtered result set |

Notification delivery attempts are shown in **Settings > Notifications**. They are stored in the notification delivery log rather than the local action log.
