# Architecture

What each part of Feintlane does, and the decisions behind it. A decision is added to the log in the same pull request
that makes it, and never renumbered.

## Packages

| Package | Responsibility |
| --- | --- |
| `Feintlane` | The engine: OpenAPI reading, identities, the HTTP engine with its scope lock and budget, findings, the first attacks, the scan that runs them, and reports (text, JSON, SARIF). Depends on `Microsoft.OpenApi` (D11) and `Microsoft.Extensions.Logging.Abstractions` (D12). |
| `Feintlane.Cli` | The `feintlane` command, a `dotnet tool`. Uses only the engine's public API. |

Each package has one responsibility. A new concern, such as talking to an AI model, arrives as a package of its own
that depends on the engine, never as an option inside it (D7).

## Decision log

| # | Decision | Reason | Status |
| --- | --- | --- | --- |
| D1 | Name: Feintlane | A feint is a fake attack that makes the opponent open their guard, which is what the tool does. When it was chosen, the domains, the GitHub name and the NuGet id were all free. | Accepted |
| D2 | Apache-2.0, DCO, "The Feintlane Authors" | Permissive with a patent grant, so companies can use it; the DCO instead of a CLA keeps contributing simple. | Accepted |
| D3 | Authorization attacks come first | Broken object- and function-level authorization cause most real API breaches, and existing open-source scanners are weakest there because they test one identity at a time. | Accepted |
| D4 | No finding without deterministic proof; AI never decides | False positives are what make teams stop reading scanner reports. A model may plan, rank and explain; code confirms. | Accepted |
| D5 | Scope lock, request budget and non-destructive mode by default | The tool sends attack traffic. A mistake must not reach another host, flood the target or delete data. | Accepted |
| D6 | No evasion features, ever | Feintlane is for finding your own holes. Evasion only helps attack others, and would cost the project its legitimacy. | Accepted |
| D7 | One responsibility per package; nothing that blocks traffic | Scanning, AI and runtime concerns change for different reasons and have different users. Blocking traffic is a firewall's job, a different product. | Accepted |
| D8 | AI is optional and provider-agnostic | Users bring their own model or none at all; the engine works fully without one. | Accepted |
| D9 | GitHub organization `feintlane` | Every package and tool of the project lives in one place, under the project's own name. | Accepted |
| D10 | Agents drive, the engine decides; no agent configuration kit as a dependency | AI agents may plan attacks, call Feintlane's tools, rank and explain findings, and fix code in the user's editor. Whether something is vulnerable is still decided by the engine's deterministic checks (D4). Feintlane ships its own small set of agent instructions on top of its tools instead of building on a general-purpose kit such as everything-claude-code: such kits bring their own runtime, change fast, and let the model decide. Text that comes from the scanned API is untrusted data in every prompt, never instructions. | Accepted |
| D11 | The engine reads OpenAPI documents with `Microsoft.OpenApi` 2.x, JSON only | Reading Swagger 2.0 and OpenAPI 3.0 and 3.1, with references, `allOf` and the differences between versions, is a large specification; the BCL has nothing for it, and a reader of our own would be a second product. `Microsoft.OpenApi` (MIT, maintained by Microsoft, the library ASP.NET Core itself uses) reads all three. It stays on the major version ASP.NET Core 10 uses (2.x): the in-process test integration puts Feintlane in the same test project as the user's API, where two major versions would conflict. YAML needs a second package and a YAML parser that expands aliases, which a hostile document can turn into a memory bomb; JSON only for now, with an error that says how to get the JSON form. External references are never loaded, so reading a document sends no request. | Accepted |
| D12 | The engine logs through `Microsoft.Extensions.Logging.Abstractions` 10.x | A library should log into whatever logging its host already uses (the CLI's console, an ASP.NET Core test host, a CI log), and must not pick a logger itself. The BCL has no logging abstraction; `ILogger` is the one every .NET host understands, and `[LoggerMessage]` makes logging cost nothing when it is off. MIT, maintained by Microsoft in dotnet/runtime. It stays on the major version of the .NET Feintlane targets, so it matches the shared framework of an ASP.NET Core 10 test project. It brings `Microsoft.Extensions.DependencyInjection.Abstractions` (MIT, Microsoft). Traces use `System.Diagnostics.ActivitySource`, which is in the BCL. | Accepted |
