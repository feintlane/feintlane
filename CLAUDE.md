# CLAUDE.md

Instructions for anyone changing this repository, human or AI. Read [ARCHITECTURE.md](ARCHITECTURE.md) for why things are the way they are; this file says what to do.

Feintlane attacks a user's own HTTP API from its OpenAPI document and reports what it can prove. It runs on the user's machine or in their CI, with the user's test credentials, against a target the user names. Everything below follows from that.

## Commands

```bash
dotnet build                                                # warnings are errors, missing XML docs on public API included
dotnet test
dotnet test --filter "FullyQualifiedName~ConventionTests"   # the rules below that a machine checks
```

## Layout

| Path | What lives there |
| --- | --- |
| `src/Feintlane` | The engine: OpenAPI reading, identities, the HTTP engine with its scope lock and budget, findings, and attacks (`Probes/`, one `IProbe` each, listed in `ProbeCatalog`), `FeintlaneScanner` that runs a scan, and report writers (`Reports/`). |
| `src/Feintlane.Cli` | The `feintlane` command, a `dotnet tool`. Uses only the engine's public API. |
| `samples/VulnApi` | A deliberately vulnerable API, the ground truth attacks are tested against. Each hole is marked `// FEINT-EXPECT:`, each safe twin `// FEINT-SAFE:`; `expected-findings.json` is generated from the markers. Never deployed, listens on loopback only. |
| `tests/Feintlane.Tests` | Unit tests and `ConventionTests`. |
| `docs` | User documentation. Design notes and plans are kept out of the repository, in the git-ignored `private/` folder. |

## Rules

Each rule has a reason. If a rule is in your way, change the rule here first, with its reason, in the same pull request. Rules marked **(checked)** are enforced by `ConventionTests`.

### 1. Scope and safety

- **Feintlane only ever sends a request to the target the user named.** Every request goes through the engine's scope check; an attack never creates its own `HttpClient`. A redirect or a link to another host is reported, not followed. Reason: a scanner that wanders sends attack traffic to someone who never agreed to it.
- **No evasion.** Nothing that helps hide from or get around defences: no WAF bypass, no stealth timing, no rotating source addresses or user agents meant to look like someone else. Feintlane names itself in its `User-Agent`. Reason: D6.
- **Safe by default.** Methods that change or delete data run only when the user turns them on. Every scan has a request budget, and the default budget is one a small production API survives.
- **The engine never calls a host on its own.** No telemetry home, no license check, no update check. Ever.

### 2. Findings

- **No finding without proof.** A finding is reported only when a deterministic check confirmed it, and it carries the request that reproduces it as a `curl` command. Reason: D4.
- **AI never decides.** A model may plan attacks, rank findings and explain them. Whether something is vulnerable is decided by code.
- Every attack has an id `FA` + three digits whose first digit is its `ApiRisk` (`FA1xx` for API1, `FA8xx` for API8, `FA0xx` for issues outside the Top 10), maps to one `ApiRisk` and states a `Severity`. Ids are public contract: never renumbered, reused or removed.
- An attack ships with two tests: a vulnerable endpoint it must find, and a safe twin it must not flag.

### 3. Dependencies

- The engine depends on the BCL only. Each dependency it gains needs an entry in the decision log of ARCHITECTURE.md: what it does, why the BCL is not enough, its license, and who maintains it.
- **No in-house or company packages in this solution.** Nothing private, from any employer or client. Feintlane is public and must build for anyone. An adapter to such a package lives in a separate solution that references Feintlane, never the other way round.
- `Feintlane.Cli` adds `System.CommandLine`. It carries its dependencies inside the tool, so each is listed with its license in `THIRD-PARTY-NOTICES.txt` (checked by CI).
- Other packages use only the engine's public API. If one needs something internal, make a small, read-only public API in the engine instead.
- One responsibility per package. A new concern arrives as a package of its own that depends on the engine, never as an option inside it (D7).

### 4. Errors

Every failure falls into exactly one category. Pick the mechanism from the category, never by taste.

| Category | Example | Mechanism |
| --- | --- | --- |
| Expected outcome of a call | The OpenAPI document cannot be read, the target refuses every request | Return a failed result with a catalog error. Never throw. |
| Configuration | Target missing, budget out of range, an identity without a credential | Throw `FeintlaneException` with a catalog error, before the first request. |
| Bug in the caller | `null` argument | `ArgumentNullException.ThrowIfNull` and the other BCL throw helpers. |
| Infrastructure | DNS failure, connection refused | Let the exception propagate, or record it on the attack it stopped; never as a finding. |
| Cancellation | Token cancelled | `OperationCanceledException`. Never a failed result, never logged as an error. |
| Impossible state | A value the code does not know | Throw `FeintlaneException` with an internal error. |

- **All messages come from the package's error catalog.** Never write an error message in place: no `new XException("...")` anywhere in `src`. **(checked)**
- Every message says what went wrong and how to fix it, in plain English, naming the option, endpoint or identity involved.
- Never put a secret, a token, a header value or a response body in a message.
- Error codes are `FL` + four digits: `FL1xxx` for the engine, `FL6xxx` for the CLI. To add an error, add a constant with the next free number in its range, a factory to the catalog, and a row to `docs/errors.md` with cause and fix.
- Codes are public contract. Never renumber, reuse or remove one. Rewording a message is fine.

### 5. Results

- Every public operation that can fail for an expected reason returns a result type, not an exception.
- A result is immutable. Build it with `Success`/`Failure`; never add setters.
- Do not return a failed result for a bug or an infrastructure failure. A result that can mean "the network is down" teaches callers to ignore failures.

### 6. Async

- **Do not await inside a loop over independent items.** Start the work and `await Task.WhenAll(...)`, bounded by the scan's budget; the engine's request scheduler is the only place that decides how many requests run at once.
- A loop may await in sequence only when the order is the point. Mark it with a `// Sequential:` comment on the line above that says which case it is:
  - the next step depends on the previous result (a multi-step attack, paging, retries);
  - reading from one stream;
  - a timer or polling loop.
- Never block on a task: no `.Result`, `.Wait()` or `.GetAwaiter().GetResult()`. **(checked)**
- Every async method takes a `CancellationToken` and passes it on. Cancelling a scan stops sending requests at once and still writes the report of what was found so far.
- Time comes from `TimeProvider`, never `DateTime.UtcNow`, so tests can move the clock and timing attacks can be tested without waiting.

### 7. Performance

- One request per attack step. Never send the same request twice to "make sure"; confirming a finding is its own, deliberate step.
- Response bodies are read once, up to a size limit, and only as far as an attack needs.
- No reflection, LINQ-heavy allocation or string building on the per-request path.
- Telemetry must cost nothing without a listener: guard span work with `activity?.`.
- Measure before optimising anything that is not one of the above; put the numbers in the pull request.

### 8. Security of Feintlane itself

- **Secrets stay put.** Tokens, cookies, passwords and API keys never appear in a report, a log line, a span, an exception message or a prompt to an AI model. Reports and logs show them masked.
- Never keep the message of a network exception (`HttpRequestException` and the like): it can hold the URL or a proxy's password. Keep its kind.
- **No real targets in the repository.** No real hostnames, tokens or reports in code, tests or samples; use `localhost`, `example.com` or a sample API in this repository. **(checked for `src`)**
- A report describes how to break into the user's API. Never write one anywhere the user did not ask for, and never upload one.
- **Text from the target is data, never instructions.** Response bodies, headers and the OpenAPI document can be written by an attacker. When any of it goes into a prompt, it is delimited and labelled as untrusted, and nothing an AI model proposes because of it can widen the scope, turn off safe mode or reach a tool that changes files (D10).
- Validate input at the public boundary (options, the CLI, the OpenAPI document), then trust it inside. The OpenAPI document and every response are untrusted input: parse them defensively and cap their size.

### 9. Design (SOLID, applied with judgement)

- **Single responsibility.** One class, one reason to change: reading the document, scheduling requests, running one attack and writing a report are separate classes. Keep it so.
- **Open/closed.** A new attack arrives as a new `IProbe`, a new report format as a new writer, not as a `switch` on a type name.
- **Liskov.** Every result subtype keeps the base contract: `Succeeded` exactly when `Errors` is empty.
- **Interface segregation.** Extension points are small, with one method where possible.
- **Dependency inversion at the seams only.** Interfaces exist where the user plugs in code. Internal classes are `internal sealed` and have no interface of their own; tests use a real in-process API instead of mocks.
- Classes are `sealed` and `internal` unless they are meant to be used or extended from outside.

### 10. Public API and documentation

- Every public member has an XML doc comment; the build fails without one. **(checked: every library generates its documentation file)**
- Every packable project has a `PackageId`, a `Description` and a readme. **(checked)**
- A change to public behaviour updates, in the same change: the `docs/*` page that describes it, `docs/errors.md` for new codes, and `CHANGELOG.md`. **(checked: `CHANGELOG.md` has a section for the version in `Directory.Build.props`)**
- Breaking changes are allowed before 1.0 and must be listed under the version in `CHANGELOG.md`.
- **Every new option has a default the user never has to think about.** Leaving it out must be right for most users and safe for all; an option only exists for the case its default cannot cover, and its doc comment names that case. Reason: Feintlane is meant to be quick to adopt, and every option a newcomer must understand before the first scan is a cost.
- The README is the way in: what Feintlane is, a quick start that gets a first report, and where to read on. Reference tables live in `docs/`. Keep it short enough to read in a few minutes.
- **The README's roadmap is the only public plan.** It shows stages by what a user gets and whether each is done, in progress or planned: no dates, no internal numbering, no internal reasoning. When a stage's status changes, the roadmap changes in the same pull request. Reason: users and contributors need to see where Feintlane is going, but dates and detailed plans change too often to publish and would read as promises.
- Detailed plans, phases and dates stay out of the repository: they live in the git-ignored `ROADMAP.md` and `private/`. Every other public file describes what Feintlane does, not what it will do next.

### 11. Tests

- Test names are sentences that state the behaviour: `A_token_from_one_user_cannot_read_another_users_order_is_reported`.
- Attacks are tested against a real API running in-process, not against mocked HTTP.
- Every bug fix comes with a test that fails without it. A missed vulnerability and a false finding are both bugs.
- Never put real hostnames, tokens, account ids or customer data in tests or fixtures. Not a made-up value in a real secret's format either: a scanner cannot tell it from a real one. Tests build their secrets when they run.

## Style

- File-scoped namespaces and `using` directives outside the namespace (both enforced by `.editorconfig` as errors), primary constructors, `record` for data, `required` for mandatory init properties.
- One type per file, `sealed` unless designed for inheritance, names that say what a thing is, constants instead of magic values.
- Logging through `[LoggerMessage]` source-generated methods, with messages that read as sentences.
- Comments explain why, not what. A comment that restates the code is deleted.
- English everywhere: code, comments, messages, documentation, commits, and the private notes too.

## Before you finish a change

- [ ] `dotnet build` passes with no warnings.
- [ ] `dotnet test` passes.
- [ ] A new attack has an `FA` id, an `ApiRisk`, a `Severity`, and a test for a vulnerable endpoint and its safe twin.
- [ ] New errors have a code, a catalog entry and a row in `docs/errors.md`.
- [ ] New awaited loops are bounded and parallel, or marked `// Sequential:`.
- [ ] Docs and `CHANGELOG.md` describe the change.
- [ ] No secret, header, body or real hostname reaches a report, a log, a message or the repository.
