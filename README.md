<p align="center">
  <img src="assets/icon.png" alt="Feintlane" width="96" height="96" />
</p>

<h1 align="center">Feintlane</h1>

<p align="center">
  <a href="https://github.com/feintlane/feintlane/actions/workflows/ci.yml"><img src="https://github.com/feintlane/feintlane/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License: Apache-2.0" /></a>
  <img src="https://img.shields.io/badge/.NET-10-512BD4" alt=".NET 10" />
  <img src="https://img.shields.io/badge/status-pre--release-orange" alt="Status: pre-release" />
</p>

**Feintlane attacks your own API the way a real attacker would, before a real attacker does, and reports only what it can prove.**

A *feint* is the fencer's fake attack: it makes the opponent open their guard. Feintlane does the same to an HTTP API.
Give it the OpenAPI (Swagger) document and the credentials of one or more test users. It maps every endpoint, then
tries what attackers try: reading another user's data by changing an id, calling admin functions as a normal user,
sending fields the API should not accept, leaving the token out, sending what the schema forbids. Each finding comes with
the exact request that proves it, so you can run it again yourself.

> **Status: pre-release.** The project, its checks and its release pipeline are in place; the scanner is being built.
> Nothing here scans anything yet.

## Why

Most API breaches are not clever. One user asks for `/orders/1042` instead of `/orders/1041` and gets someone else's
order. Broken object-level and function-level authorization have topped the OWASP API Security Top 10 since it began,
and generic web scanners and fuzzers are weakest exactly there: they test one user at a time, so they cannot see that
user A just read user B's data.

## What it aims to be

- **Authorization first.** Several identities in one scan (anonymous, user A, user B, admin), ids harvested from real
  responses and replayed across identities.
- **No finding without proof.** Every finding is confirmed by a deterministic check and carries a `curl` command that
  reproduces it. AI may plan and explain; it never decides that something is vulnerable.
- **Safe by default.** Requests go only to the host you name, within a request budget. Destructive methods are off
  until you turn them on, ideally against a throw-away copy in a container.
- **Small.** One `dotnet tool`, no server, no database, no Java or Python. It also runs inside your xUnit tests, against
  `WebApplicationFactory`, with no port and no network.
- **For your pipeline and your assistant.** SARIF for GitHub code scanning, a GitHub Action, and an MCP server so an AI
  coding assistant can scan, fix and verify in one loop.
- **AI optional.** Bring your own model (Claude, OpenAI, Azure OpenAI, a local Ollama) or none at all. Secrets are
  masked before anything is sent to a model.

## Responsible use

Feintlane sends real attack traffic. **Run it only against systems you own or have written permission to test.**
Scanning anyone else's API may be illegal where you are. Feintlane has no features for hiding from or getting around
defences (WAF evasion, stealth, rotating source addresses), and will not get any: it is for finding your own holes.

## Development

```bash
dotnet build
dotnet test
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CLAUDE.md](CLAUDE.md).

## License

[Apache License 2.0](LICENSE). Copyright The Feintlane Authors.
