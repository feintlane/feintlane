# Changelog

All notable changes to this project are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `FA101`, a user can read another user's object (broken object level authorization, API1): with two users, Feintlane takes ids from each one's lists and asks for them as the other. It reports an endpoint only when both users read each other's object, with the answer its owner gets, the two objects' answers differ in more than their ids, and a request without credentials is refused. With more users, every pair is tried. A JSON field that changed between two reads of the same object by its owner, such as a trace id, is left out of the comparison, and the finding names it. Objects inside others, such as `/projects/{projectId}/issues/{issueId}`, are tested through the list in front of each id, up to three ids. Endpoints every signed-in user may read on purpose are left out with `--shared "/articles/*"` (`ScanOptions.Shared`). See [docs/attacks.md](docs/attacks.md#fa101).
- `FA501`, an ordinary user can call an admin endpoint (broken function level authorization, API5): with an admin given with `--admin <name>=<credential>`, Feintlane calls the admin's endpoints as the ordinary users and reports those that give one the admin's answer. Endpoints with `admin` in their path are tested without asking; name others with `--admin-only "/reports/*"`. See [docs/attacks.md](docs/attacks.md#fa501).
- Every report says which attacks could not run on which endpoints, why, and what to give so they do: a second user, an admin, an expired token, a bigger budget, full mode. An attack counts as tested only when every request it waited for was answered. It is a section of the text report, `notTested` in the JSON report and a warning notification in SARIF; the exit code does not change. See [docs/reports.md](docs/reports.md#what-a-scan-could-not-test).
- `--identity bob` and `--admin admin`, a name without a credential, read it from `FEINTLANE_BOB` and `FEINTLANE_ADMIN`, so no credential has to be on the command line. The proofs in the report read the same variables. A variable that is missing or empty stops the scan before the first request (`FL6004`). `<name>=<credential>` works as before. See [docs/cli.md](docs/cli.md).
- For code: `ProofVariable.NameFor` gives the variable that goes with an identity.
- For code: `ScanOptions.Admin`, `ScanOptions.AdminOnly` and `ScanResult.NotTested` (`UntestedAttack`).

### Fixed

- A cancelled scan could still send a few of the requests that were waiting for their turn. Now none is sent after the cancellation.

## [0.1.1-preview.1] - 2026-12-11

### Security

- A credential with a space typed without quotes, such as `--auth Bearer <token>`, was printed back in the command's error message, and so could reach a terminal or a CI log. The command now gives the position of an argument it does not recognize (`FL6003`), never its value, and hides every typed value in its other command-line errors. If you ran 0.1.0-preview.1 that way in a CI job whose logs others can read, replace that token.

## [0.1.0-preview.1] - 2026-12-10

The first scans: `feintlane scan` reads an API's OpenAPI document, attacks every endpoint and reports what it proved,
each finding with a `curl` command that shows it again. This release finds missing and forged tokens and
misconfiguration.

### Added

- `feintlane scan --spec <document> --target <url>`: prints the report, writes it as JSON (`--json`) or SARIF 2.1.0 for GitHub code scanning (`--sarif`), and exits with 0 when clean, 1 on findings at or above `--fail-on` (default `low`), 2 when it cannot scan and 130 when cancelled. `--auth` is read from `FEINTLANE_AUTH` when left out. See [docs/cli.md](docs/cli.md).
- Eight attacks, on every endpoint: an endpoint that answers without the credentials its document asks for (`FA201`), a forged token signature (`FA202`), an expired token (`FA203`) and an unsigned `alg: none` token (`FA204`); CORS that lets any origin read with credentials (`FA801`), a missing `X-Content-Type-Options: nosniff` (`FA802`), a stack trace in a response (`FA803`) and `TRACE` echoing the request (`FA804`). See [docs/attacks.md](docs/attacks.md).
- OpenAPI documents: Swagger 2.0, OpenAPI 3.0 and 3.1, in JSON, from a file or a URL, up to 16 MiB. Redirects are not followed and external references are not loaded; a document given by URL must arrive within 60 seconds.
- Identities: anonymous always, `default` from `--auth`, and more with `--identity <name>=<credential>`, each with a bearer or basic token, or a key in a header, query parameter or cookie.
- Safety: requests go only to the target named, and a target that is not this machine or a private network needs `--i-own-this-target`. A request budget (default 1,000), at most 4 requests at once and a 10-second timeout by default; only methods that change nothing unless `--mode full`; no redirect followed; Feintlane names itself in its `User-Agent`; at most 1 MiB of a response is read.
- Findings with their attack id, OWASP category, severity, endpoint, identity, evidence and proof. Credentials never appear in a finding, a report, a log or an error message: proofs read them from environment variables, and cookie values the API sets are masked. See [docs/findings.md](docs/findings.md).
- A scan whose target answers no request, or whose document URL cannot be reached, fails instead of passing for a clean scan.
- For code: `FeintlaneScanner.ScanAsync` with `ScanOptions` returns a `ScanResult`; cancelling throws `ScanCanceledException` with the findings proved before. `TextReportWriter`, `JsonReportWriter` and `SarifReportWriter` write reports behind `IReportWriter`. See [docs/reports.md](docs/reports.md).
- Every error has a code (`FL1xxx` from the engine, `FL6xxx` from the command) with its cause and fix in [docs/errors.md](docs/errors.md).
- `Feintlane` now depends on `Microsoft.OpenApi` 2.x and `Microsoft.Extensions.Logging.Abstractions` 10.x (both MIT).

## [0.0.1-preview.1] - 2026-12-10

The first package, to set up the project and its release pipeline. It scans nothing yet.

### Added

- `Feintlane`, the engine package, with `Severity` and `ApiRisk` (the OWASP API Security Top 10, 2023).
- `Feintlane.Cli`, the `feintlane` command as a .NET tool, with `--help` and `--version`.
