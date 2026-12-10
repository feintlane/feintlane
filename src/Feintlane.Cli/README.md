# Feintlane.Cli

The `feintlane` command. It attacks your own HTTP API from its OpenAPI document, the way a real attacker would, and
reports only what it can prove with a request you can run again.

> **Pre-release.** This version sets up the package and its release pipeline; the `scan` command is being built. See the
> [repository](https://github.com/feintlane/feintlane).

```bash
dotnet tool install --global Feintlane.Cli --prerelease
feintlane --version
```

Use it only on systems you own or have written permission to test.
