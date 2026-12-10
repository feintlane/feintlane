# Changelog

All notable changes to this project are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `FeintlaneError`: the code and message every failed result carries. The codes are listed, with their cause and fix, in [docs/errors.md](docs/errors.md).
- The engine reads OpenAPI documents (Swagger 2.0, OpenAPI 3.0 and 3.1, in JSON) from a file or a URL, without following redirects or loading external references, and up to 16 MiB. It is not yet reachable from the command line.
- `Feintlane` now depends on `Microsoft.OpenApi` 2.x (MIT).
- `FeintlaneException`: thrown for a configuration mistake before the first request, carrying a `FeintlaneError`.
- The engine sends requests only to the target named, building and checking every URL on it; a target that is not this machine or a private network must be confirmed. It keeps a request budget (default 1,000), a limit on requests at once (default 4) and a timeout (default 10 seconds), sends only methods that change nothing unless told otherwise, never follows a redirect, names itself in its `User-Agent`, and reads at most 1 MiB of a response. Identities carry a bearer or basic token, or a key in a header, query parameter or cookie; no credential reaches a log, a trace or an error message. Not yet reachable from the command line.
- `Feintlane` now depends on `Microsoft.Extensions.Logging.Abstractions` 10.x (MIT).
- `Finding`, `FindingProof` and `ProofVariable`: a proved hole with its attack id, OWASP category, severity, endpoint, identity and evidence, and a `curl` command that sends the proving request again, reading credentials from environment variables. Credentials, and cookie values the API sets, never appear in a finding. See [docs/findings.md](docs/findings.md).
- The first attacks, run on every endpoint against an API's sample requests: an endpoint that answers without the credentials its document asks for (`FA201`), a forged token signature (`FA202`), an expired token (`FA203`) and an unsigned `alg: none` token (`FA204`); CORS that lets any origin read with credentials (`FA801`), a missing `X-Content-Type-Options: nosniff` (`FA802`), a stack trace in a response (`FA803`) and `TRACE` echoing the request (`FA804`). See [docs/attacks.md](docs/attacks.md). Not yet reachable from the command line.

- `FeintlaneScanner.ScanAsync` runs a whole scan from `ScanOptions` and returns a `ScanResult` with the findings and the traffic it took (`ScanTraffic`). Cancelling it throws `ScanCanceledException`, which holds the findings proved before. `SafetyMode` is now public. See [docs/reports.md](docs/reports.md).
- Reports: `TextReportWriter`, `JsonReportWriter` and `SarifReportWriter` (SARIF 2.1.0, for GitHub code scanning), behind `IReportWriter`. See [docs/reports.md](docs/reports.md).
- An OpenAPI document given by URL must arrive within 60 seconds (`FL1020`).
- `feintlane scan`: scans an API from the command line and prints the report, with `--json` and `--sarif` to write it to files and `--fail-on` to choose which findings fail the command. Exit codes: 0 clean, 1 findings, 2 could not scan, 130 cancelled. `--auth` is read from `FEINTLANE_AUTH` when left out. See [docs/cli.md](docs/cli.md).
- A scan whose target answers no request is a failed result (`FL1022`), and so is a document URL that cannot be reached (`FL1021`): neither can pass for a clean scan.
- The sample API prints a valid and an expired token for each run, with the scan command that uses them.

### Changed

- The header of a JSON Web Token is no longer masked in a proof: it is the same for every user. The claims and the signature still are.

## [0.0.1-preview.1] - 2026-12-10

The first package, to set up the project and its release pipeline. It scans nothing yet.

### Added

- `Feintlane`, the engine package, with `Severity` and `ApiRisk` (the OWASP API Security Top 10, 2023).
- `Feintlane.Cli`, the `feintlane` command as a .NET tool, with `--help` and `--version`.
