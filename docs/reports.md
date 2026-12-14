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

## Report formats

Every writer takes a result and a stream; the caller chooses where the report goes. A report describes how to break into
your API: keep it where you keep other security findings, and do not publish it. No report holds a credential (see
[findings.md](findings.md)).

### Text: `TextReportWriter`

For a terminal or a CI log. Findings are grouped by attack, the most severe first, each endpoint with its evidence and
the `curl` command that proves it. It ends with a count by severity and notes on what the scan could not reach.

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
