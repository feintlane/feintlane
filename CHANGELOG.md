# Changelog

All notable changes to this project are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `FeintlaneError`: the code and message every failed result carries. The codes are listed, with their cause and fix, in [docs/errors.md](docs/errors.md).
- The engine reads OpenAPI documents (Swagger 2.0, OpenAPI 3.0 and 3.1, in JSON) from a file or a URL, without following redirects or loading external references, and up to 16 MiB. It is not yet reachable from the command line.
- `Feintlane` now depends on `Microsoft.OpenApi` 2.x (MIT).

## [0.0.1-preview.1] - 2026-12-10

The first package, to set up the project and its release pipeline. It scans nothing yet.

### Added

- `Feintlane`, the engine package, with `Severity` and `ApiRisk` (the OWASP API Security Top 10, 2023).
- `Feintlane.Cli`, the `feintlane` command as a .NET tool, with `--help` and `--version`.
