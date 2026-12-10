# Feintlane.Cli

The `feintlane` command. It attacks your own HTTP API from its OpenAPI document, the way a real attacker would, and
reports only what it can prove with a request you can run again.

> **Pre-release.** It finds missing and forged tokens and misconfiguration today. See the
> [repository](https://github.com/feintlane/feintlane) for the attacks, options and exit codes.

```bash
dotnet tool install --global Feintlane.Cli --prerelease

export FEINTLANE_AUTH="Bearer <a test user's token>"
feintlane scan --spec http://localhost:5080/openapi/v1.json --target http://localhost:5080 --sarif feintlane.sarif
```

Each finding is printed with the `curl` command that proves it. The command exits with 1 when it finds a hole at or
above `--fail-on` (default `low`), 2 when it cannot scan.

Use it only on systems you own or have written permission to test.
