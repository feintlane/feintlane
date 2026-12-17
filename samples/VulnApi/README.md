# VulnApi

A small HTTP API with security holes put in on purpose. Feintlane's attacks are tested against it: each attack must find
the hole it is written for and leave the safe twin next to it alone.

> **Never deploy this.** It is broken by design. It listens on `127.0.0.1` only, whatever `--urls` says, and its token
> signing key is new on every start.

## Run it

```bash
dotnet run --project samples/VulnApi
```

It answers on `http://127.0.0.1:5080` (set `Port` to change it) and serves its OpenAPI document at
`/openapi/v1.json`. On start it prints the tokens for this run, one for each of two users, one for an admin and an expired
one, and the `feintlane scan` command that uses them:

```bash
feintlane scan --spec http://127.0.0.1:5080/openapi/v1.json --target http://127.0.0.1:5080 \
  --auth "Bearer <alice's token>" --identity "bob=Bearer <bob's token>" --identity "expired=Bearer <expired token>" \
  --admin "admin=Bearer <the admin's token>" --admin-only "/operations/*" \
  --shared "/articles/*"
```

The scan must report every finding in [expected-findings.json](expected-findings.json) and nothing else, and name as not
tested exactly what [expected-untested.json](expected-untested.json) lists. Scripts can
pass `--TokenFile <path>` to get the tokens as `FEINTLANE_AUTH=...`, `FEINTLANE_BOB=...`,
`FEINTLANE_ADMIN=...` and `FEINTLANE_EXPIRED=...` lines, which a scan with `--identity bob --identity expired --admin admin`
reads.

## The holes

Every hole is marked in the code on the line above the endpoint, and so is its safe twin:

```csharp
// FEINT-EXPECT: FA801 GET /partners/catalog
app.MapGet("/partners/catalog", Catalog).RequireCors(CorsPolicies.AnyOrigin);

// FEINT-SAFE: FA801 GET /catalog
app.MapGet("/catalog", Catalog).RequireCors(CorsPolicies.AllowList);
```

A marker is the attack id, the HTTP method the attack sends and the route as the OpenAPI document writes it. The full
list is [expected-findings.json](expected-findings.json): a scan of VulnApi must report every finding in it and nothing
else.

| Area | Code | Holes |
| --- | --- | --- |
| Object level authorization (API1) | [AuthorizationEndpoints.cs](AuthorizationEndpoints.cs) | Any signed-in user opens any letter by its id; customers open each other's claims, but not support's; statements open to anyone, with a trace id that changes on every answer |
| Authentication (API2) | [AuthenticationEndpoints.cs](AuthenticationEndpoints.cs) | A documented token that is never checked; a signature that is never verified; an expiry that is never read; `alg: none` accepted |
| Function level authorization (API5) | [AdminEndpoints.cs](AdminEndpoints.cs) | Admin endpoints that check who calls but not whether they are an admin: a list, one item of a list that is checked, and one whose path does not say it is an admin's |
| Objects inside others (API1) | [NestedEndpoints.cs](NestedEndpoints.cs) | Any signed-in user opens any file by its folder's id and its own, though the folder's list of files is checked |
| Changing data | [WriteEndpoints.cs](WriteEndpoints.cs) | None: an endpoint that a scan in safe mode leaves alone, and says so |
| Misconfiguration (API8) | [MisconfigurationEndpoints.cs](MisconfigurationEndpoints.cs) | Any origin allowed with credentials; no security headers; a stack trace in an error response; `TRACE` echoing the request |

Each hole is one mistake and nothing else, so one attack finds it. An endpoint that checks no token at all is one
finding, not one for every kind of bad token.

## Adding a hole

1. Add the endpoint with its one mistake, and a safe twin that does the same work correctly. Mark both.
2. Run the tests with `FEINTLANE_WRITE_EXPECTED=1` to write `expected-findings.json` and `expected-untested.json`, read
   the diff of the second, and commit both.
3. Add a test to `tests/Feintlane.Tests/Samples/VulnApiTests.cs` that shows, with a request written by hand, that the
   hole is a hole and the twin is safe.

The tests also check that every marker names a route the app answers and that every hole has a safe twin.
