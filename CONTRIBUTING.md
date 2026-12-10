# Contributing

Thanks for taking the time. Bug reports, questions and pull requests are all welcome. Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Before you start

Read [CLAUDE.md](CLAUDE.md) for the rules and [ARCHITECTURE.md](ARCHITECTURE.md) for the reasons behind them. Some rules are checked by `ConventionTests` and fail the build.

For anything larger than a small fix, open an issue first and describe what you want to change. Feintlane has one job, finding security holes in an HTTP API by attacking it, and stays small on purpose.

Two kinds of change are never accepted, however they are framed: anything that helps hide from or get around defences (WAF evasion, stealth, rotating source addresses), and anything that reaches a host other than the one the user named.

## Building and testing

You need the .NET 10 SDK, 10.0.400 or later (`global.json`).

```bash
dotnet build
dotnet test
```

The build treats warnings as errors, including a missing XML comment on a public member.

## Pull requests

- Keep a pull request to one change, and say in the description what it does and why.
- Add or update tests for behaviour you change. A new attack needs a vulnerable endpoint that it finds and a safe one
  that it does not flag, both in [samples/VulnApi](samples/VulnApi/README.md) and marked there. The attack itself is a
  new probe in `src/Feintlane/Probes`, listed in `ProbeCatalog`, with a section in [docs/attacks.md](docs/attacks.md).
- Match the surrounding code: file-scoped namespaces, one type per file, names that say what a thing is.
- Never put a real hostname, token or report in code, tests or an issue.
- Sign off every commit (see below).

## Checks on a pull request

| Check | What it does |
| --- | --- |
| Unit tests on Linux, Windows and macOS | Builds and runs every test. macOS runs on main, weekly and by hand. |
| Packages | Packs the packages, fails on a dependency with a known vulnerability, and checks that every library the `Feintlane.Cli` tool carries is listed in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt). |
| Signed off (DCO) | Every commit has a `Signed-off-by:` line with its author's email. |
| CodeQL | Looks for security problems in the code. |
| Dependency review | Fails when the change adds a dependency with a known vulnerability or under a license outside the allowed list. |

## Signing off your commits (DCO)

By signing off a commit you certify the [Developer Certificate of Origin](DCO): that you wrote the change, or otherwise have the right to submit it under the project's license.

```bash
git commit -s -m "Find ids in nested arrays"
# Signed-off-by: Your Name <you@example.com>
```

Forgot it? `git rebase --signoff origin/main` signs off every commit of your branch; then push it again with `--force-with-lease`.

## Releasing

Packages are published by [release.yml](.github/workflows/release.yml) when a version tag is pushed. The workflow holds no API key: nuget.org trusts this repository's `release.yml` through trusted publishing.

1. Set `<Version>` in `Directory.Build.props`.
2. Give the version its section in `CHANGELOG.md`, with the date: `## [0.1.0] - 2027-01-15`. The section becomes the release notes.
3. Merge to `main`, then tag that commit and push the tag: `git tag v0.1.0 && git push origin v0.1.0`.

A version with a hyphen, such as `0.1.0-preview.1`, is marked as a pre-release. A version on nuget.org cannot be replaced, only unlisted: if something is wrong after publishing, fix it and release the next version.

## License

By contributing you agree that your contribution is licensed under the [Apache License 2.0](LICENSE), and you keep the copyright of what you contributed. Add yourself to [AUTHORS](AUTHORS) in your first pull request if you like.
