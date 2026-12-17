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

> **Status: pre-release.** Feintlane scans for missing and forged tokens, for misconfiguration and, given two test
> users and an admin, for users who read each other's objects or call the admin's endpoints. More authorization attacks,
> what it is for, come next. See the [roadmap](#roadmap).

## Quick start

```bash
dotnet tool install --global Feintlane.Cli --prerelease

# A test user's token, kept off the command line
export FEINTLANE_AUTH="Bearer <token>"
feintlane scan --spec http://localhost:5080/openapi/v1.json --target http://localhost:5080 --sarif feintlane.sarif
```

Add a second test user with `--identity bob` and their token in `FEINTLANE_BOB`, and the scan also tries to read one
user's objects as the other; add an admin with `--admin admin` and `FEINTLANE_ADMIN`, and it tries the admin's endpoints
as the ordinary users.

Each finding is printed with the `curl` command that proves it, and the report ends with what the scan could not test
and what to give it so it can. The command exits with 1 when it finds a hole, so a CI job fails on it. Read on:

- [The command](docs/cli.md): every option, exit codes, and a GitHub Actions example.
- [Attacks](docs/attacks.md): what each attack proves and how to fix the hole.
- [Findings](docs/findings.md) and [reports](docs/reports.md): what a report holds, and scanning from code.
- [Errors](docs/errors.md): every error code with its cause and fix.

To try it without an API of your own, run the deliberately vulnerable [sample API](samples/VulnApi/README.md): it prints
the scan command with its tokens.

## Why

Most API breaches are not clever. One user asks for `/orders/1042` instead of `/orders/1041` and gets someone else's
order. Broken object-level and function-level authorization have topped the OWASP API Security Top 10 since it began,
and generic web scanners and fuzzers are weakest exactly there: they test one user at a time, so they cannot see that
user A just read user B's data.

## How it works

A scan is a pipeline. Every request leaves through one gate, and every finding passes through one judge.

```mermaid
flowchart LR
    doc["OpenAPI document<br/>(URL or file)"] --> map["1 · Endpoint map<br/>paths, parameters, bodies"]
    ids["Test identities<br/>anonymous, user A,<br/>user B, admin"] --> plan
    map --> plan["2 · Attack plans<br/>built-in catalog,<br/>optional AI planner"]
    plan --> engine["3 · HTTP engine<br/>scope lock, request budget,<br/>safe mode"]
    engine -- requests --> api[("Your API")]
    api -- responses --> check{"4 · Deterministic<br/>check"}
    check -- proven --> finding["5 · Finding<br/>with a curl command<br/>that reproduces it"]
    check -- not proven --> dropped["Dropped,<br/>never reported"]
    finding --> report["6 · Report<br/>console, JSON, SARIF"]
```

1. **Map the API.** Feintlane reads the OpenAPI document (2.0, 3.0 or 3.1) and builds a map of every endpoint: its
   path, parameters, request body and the security it declares, with a valid sample value for each input.
2. **Plan the attacks.** For each endpoint it picks the attacks that apply, from a catalog mapped to the
   [OWASP API Security Top 10](https://owasp.org/API-Security/): leave the token out, forge it, ask for another user's
   object as user B, call an admin function as a normal user, send a field the API should not accept. An AI model may
   suggest more plans; it cannot add a check of its own.
3. **Send them safely.** Every request goes through one engine that sends only to the host you named, stops at the
   request budget, follows no redirect and names itself in its `User-Agent`. Methods that change data run only when you
   turn them on.
4. **Judge with code.** A response is a finding only when a deterministic check proves it: user B got user A's order,
   the request without a token got the data, the response holds a stack trace. Anything less is dropped, so a report
   is worth reading.
5. **Keep the proof.** Each finding carries its attack id, its OWASP category, a severity, the request and an excerpt of
   the response, and a `curl` command that reproduces it. Tokens and cookies are masked everywhere.
6. **Report.** On the console, as JSON, or as SARIF for GitHub code scanning, with an exit code your pipeline can fail
   on.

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

## Roadmap

Feintlane is built in stages. Each stage ships something usable on its own and has to work before the next one starts.

```mermaid
flowchart LR
    foundation["Foundation"]:::done --> engine["Core engine<br/>and first scans"]:::done
    engine --> authz["Authorization<br/>attacks"]:::now
    authz --> coverage["Wider<br/>coverage"]:::planned
    coverage --> ci["In your tests<br/>and CI"]:::planned
    ci --> agents["AI agents<br/>and MCP"]:::planned
    agents --> stable["1.0"]:::planned

    classDef done fill:#1a7f37,stroke:#1a7f37,color:#ffffff
    classDef now fill:#bf8700,stroke:#bf8700,color:#ffffff
    classDef planned fill:#f6f8fa,stroke:#8c959f,color:#24292f
```

Green is done, amber is being built, grey is planned.

| Stage | What you get | Status |
| --- | --- | --- |
| **Foundation** | The project's rules and checks, CI on Linux, Windows and macOS, and a release pipeline that publishes to NuGet without stored keys. | Done |
| **Core engine and first scans** | `feintlane scan --spec <document> --target <url>`: OpenAPI reading, test identities, the HTTP engine with its scope lock and request budget, findings with `curl` proof, and the first attacks: missing or forged tokens (API2) and misconfiguration such as open CORS, missing security headers, leaked stack traces and `TRACE` (API8). Measured against a deliberately vulnerable sample API in this repository. | Done |
| **Authorization attacks** | What Feintlane is for: several identities in one scan, ids harvested from real responses and replayed across users and roles, to find broken object-level (API1), function-level (API5) and property-level (API3) authorization. | In progress |
| **Wider coverage** | Injection and schema-based fuzzing, unrestricted resource consumption (API4), server-side request forgery (API7), undocumented and forgotten endpoints (API9). Detection and false-positive rates published against public vulnerable APIs. | Planned |
| **In your tests and CI** | `Feintlane.Testing` to scan from an xUnit test through `WebApplicationFactory`, with no port and no network; a GitHub Action; a comparison with the last scan that shows new and fixed findings. | Planned |
| **AI agents and MCP** | An optional planner that proposes multi-step attacks the catalog cannot, which the engine still runs and judges; an MCP server, so an AI coding assistant can scan, fix and verify a finding in one loop. Bring your own model or none; secrets are masked before anything reaches a model. | Planned |
| **1.0** | A stable public API, a documentation site, and every attack documented with its id, risk and fix. | Planned |

Every stage keeps the same promises: no finding without proof, requests only to the target you named, nothing that
helps evade defences, and no call home.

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
