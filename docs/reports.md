# Scans and reports

## Running a scan from code

```csharp
using Feintlane;
using Feintlane.Reports;

var result = await FeintlaneScanner.ScanAsync(new ScanOptions
{
    Document = "openapi.json",            // a file, or the URL the API serves it at
    Target = "http://localhost:5080",
    Auth = $"Bearer {token}",             // optional: the identity "default"
});

await using var sarif = File.Create("feintlane.sarif");
await new SarifReportWriter().WriteAsync(result, sarif, CancellationToken.None);
```

| Option | Default | Change it when |
| --- | --- | --- |
| `Document` | (required) | |
| `Target` | (required) | |
| `TargetOwnershipConfirmed` | `false` | The target is not this machine or a private network, and you own it or are allowed in writing to test it. |
| `Auth` | none: anonymous only | Attacks need a signed-in user, such as the token attacks. |
| `Identities` | none | Attacks need a second user (`bob=Bearer <token>`), or an expired token (`expired=Bearer <token>`). |
| `Admin` | none | You want to know whether ordinary users can call an admin's endpoints (`admin=Bearer <token>`). |
| `AdminOnly` | none: paths with an `admin` segment | Admin endpoints have paths that do not say so, such as `/reports/*`. |
| `Shared` | none | An endpoint every signed-in user may read on purpose is reported as one user reading another's object (`/articles/*`). |
| `Mode` | `Safe`: GET, HEAD, OPTIONS, TRACE | You scan a copy of the API you can throw away and want every method attacked. |
| `RequestBudget` | 1,000 | The API is large (raise it) or fragile (lower it). |
| `MaxConcurrency` | 4 | The API limits connections. |
| `RequestTimeout` | 10 seconds | The API is slow. |
| `Logger` | none | You want to see each request, without credentials. |

What can go wrong, and how you learn about it:

- A mistake in the options, such as a target that is not a URL or an identity without a credential, throws
  `FeintlaneException` before any request. Its `Error` has a code from [errors.md](errors.md).
- A document that cannot be read or fetched, or that has no endpoint for an `AdminOnly` or `Shared` path, gives a result with `Succeeded` false and the reason in `Errors`.
- Cancelling the token stops sending requests at once and throws `ScanCanceledException`. Its `PartialResult` holds the
  findings proved before the scan stopped, with `Complete` false. Write a report of it like any other result.

`Result.Traffic` says how many requests were sent, and how many were not sent or not answered: over budget, in safe
mode, timed out or failed. An endpoint whose requests were not answered may still have a hole.

## What a scan could not test

A scan without findings means nothing for an endpoint an attack could not run on. `Result.NotTested` lists those, by
attack and reason: `AttackId`, `Reason` (a code from the table below), `Why` and `Fix` (sentences), and the `Endpoints`.
An attack counts as tested on an endpoint only when every request it waited for was answered, so a scan that ran out of
budget, timed out or ran in safe mode names what it missed. An attack that does not apply to an endpoint, such as
`FA101` on one without an id in its path, is not named. The list is empty when the scan was cancelled: then any endpoint
may not have been attacked (`Complete` is false). Finding nothing to test is not a failure: the exit code and
`Succeeded` do not change.

| Reason | What kept the attack from running | What to do |
| --- | --- | --- |
| `needs-user` | No signed-in user was given | Give a test user with `--auth` or `--identity` |
| `needs-second-user` | `FA101` compares what two users can read, and only one was given | Give a second user who owns objects of their own |
| `needs-admin` | The endpoint is for admins and no admin was given | Give one with `--admin` |
| `needs-expired-token` | No identity has an expired token; Feintlane cannot make one | Give one with `--identity expired=<token>` |
| `no-list` | No list in the document in front of the endpoint's ids, so nothing says whose object is whose | Describe the list endpoint in the document, if the API has one |
| `no-own-object` | No user's list showed an id another user's did not | Give users who each own an object of this kind |
| `parent-empty` | A list under a user's own parent object showed nothing | Give each user an object under a parent of their own |
| `owner-cannot-read` | A user could not read an object their own list showed them | Check the users' credentials and that their objects can be read |
| `user-refused` | The API refused a test user's own credentials (401 or 403) | Check the credentials; an endpoint for another role is out of this attack's reach with an ordinary user |
| `admin-refused` | The API refused the admin's credentials (401 or 403) | Check the credentials given with `--admin` |
| `nothing-to-compare` | The request the attack starts from did not succeed, or its answer was empty, such as a sample request for an id that does not exist | Give examples for the endpoint's parameters in the document |
| `shared` | The endpoint was named with `--shared` | Leave it out of `--shared` if only its owner should read it |
| `safe-mode` | A request it needed may change data, and the scan ran in safe mode | Scan a test system with `--mode full` |
| `over-budget` | The request budget ran out | Raise `--budget` |
| `timed-out` | A request got no answer within the timeout | Check the API's health, or raise `--timeout` |
| `failed` | A request failed before an answer, such as a dropped connection | Check that the API is reachable |

Reason codes are public, like attack ids: never renamed or reused. The sentences may be reworded.

## Report formats

Every writer takes a result and a stream; the caller chooses where the report goes. A report describes how to break into
your API: keep it where you keep other security findings, and do not publish it. No report holds a credential (see
[findings.md](findings.md)).

### Text: `TextReportWriter`

For a terminal or a CI log. Findings are grouped by attack, the most severe first, each endpoint with its evidence and
the `curl` command that proves it. Then a count by severity, what the scan could not test, by reason with its fix and the
first five endpoints of each attack, and notes on what it could not reach.

### JSON: `JsonReportWriter`

The whole result, for scripts and for comparing one scan with the next. `formatVersion` changes when a field is
removed or changes meaning; new fields can appear in any version.

| Field | Meaning |
| --- | --- |
| `formatVersion` | `1` |
| `tool` | `name` and `version` of Feintlane |
| `succeeded` | Whether the scan ran; when false, `errors` holds `code` and `message` of each reason and nothing else follows |
| `complete` | False when the scan was cancelled |
| `startedAt`, `durationMs` | When the scan started (ISO 8601) and how long it took |
| `api` | `title`, `document` (a URL without its query) and the number of `endpoints` |
| `target` | The base URL attacked |
| `traffic` | `requestBudget`, `sent`, `timedOut`, `failed`, `notSentInSafeMode`, `notSentOverBudget` |
| `warnings` | What the document reader could not use |
| `findings` | Each finding: `attackId`, `title`, `risk` (`API2:2023`), `riskName`, `severity` (`critical` to `info`), `endpoint`, `identity`, `evidence`, and `proof` with `curl`, `curlIsComplete`, `variables`, `statusCode`, `responseHeaders`, `responseExcerpt`, `responseTruncated` |
| `notTested` | Each attack that could not run on some endpoints: `attackId`, `reason`, `why`, `fix` and `endpoints` (see [above](#what-a-scan-could-not-test)) |

### SARIF: `SarifReportWriter`

[SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html), for GitHub code scanning and other
security dashboards.

- Every attack is a rule, with its id (`FA201`), title, OWASP category as a tag, and a link to its section in
  [attacks.md](attacks.md).
- Severity sets the level and GitHub's `security-severity`:

  | Severity | `level` | `security-severity` |
  | --- | --- | --- |
  | Critical | `error` | 9.5 |
  | High | `error` | 8.0 |
  | Medium | `warning` | 5.5 |
  | Low | `note` | 3.0 |
  | Info | `note` | 0.0 |

- A finding points at its path in the OpenAPI document, with the line when the document is a file, so code scanning
  shows the alert next to the API's description. Give the document as a path relative to the repository root for the
  link to work. The endpoint is the result's logical location.
- A fingerprint from the attack id and endpoint keeps an alert the same alert from one scan to the next.
- What the scan could not test is not a result: each attack and reason is a `warning` in the run's
  `invocations[0].toolExecutionNotifications`, with the reason code as its `descriptor`, the attack as its
  `associatedRule`, and the endpoints in its message and in `properties.endpoints`.
