# Attacks

Every attack has an id that never changes meaning: `FA` and three digits, the first being its category in the
[OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/) (`FA2xx` is API2,
`FA0xx` is outside the Top 10). An attack reports a finding only when a check in code saw the hole; see
[findings.md](findings.md) for what a finding holds.

Every attack is tested against [a deliberately vulnerable API](../samples/VulnApi) in this repository: it must find the
endpoint with the hole and leave the endpoint without it alone.

| Id | Category | Severity | Finding |
| --- | --- | --- | --- |
| [FA101](#fa101) | API1 Broken Object Level Authorization | High | A user can read another user's object. |
| [FA201](#fa201) | API2 Broken Authentication | High | The endpoint answers a request without credentials. |
| [FA202](#fa202) | API2 Broken Authentication | Critical | The endpoint accepts a token whose signature is not valid. |
| [FA203](#fa203) | API2 Broken Authentication | High | The endpoint accepts an expired token. |
| [FA204](#fa204) | API2 Broken Authentication | Critical | The endpoint accepts an unsigned token (alg none). |
| [FA501](#fa501) | API5 Broken Function Level Authorization | High | An ordinary user can call an admin endpoint. |
| [FA801](#fa801) | API8 Security Misconfiguration | Medium | Any website can read the response with the visitor's credentials (CORS). |
| [FA802](#fa802) | API8 Security Misconfiguration | Low | The response lacks security headers. |
| [FA803](#fa803) | API8 Security Misconfiguration | Low | An error response shows a stack trace. |
| [FA804](#fa804) | API8 Security Misconfiguration | Low | TRACE echoes the request back (cross-site tracing). |

## What an attack needs

Each attack sends the endpoint's sample request, built from your OpenAPI document, or a variation of it. The sample
request of an endpoint is sent once per identity and shared by every attack that reads it.

| You give | Attacks that run |
| --- | --- |
| Nothing (anonymous) | FA201, FA801, FA802, FA803, FA804 |
| A valid JSON Web Token (`--auth "Bearer <token>"`) | FA202 and FA204 too |
| A second user, with objects of their own (`--identity "bob=Bearer <token>"`) | FA101 too |
| An admin besides the ordinary user (`--admin "admin=Bearer <token>"`) | FA501 too |
| An expired JSON Web Token as one more identity (`--identity "expired=Bearer <token>"`) | FA203 too |

Feintlane cannot make an expired token without your API's key, so FA203 runs only when you give one. Endpoints that
change data are attacked only when you allow it.

The report says which attacks could not run where, and what to give so they do: a second user, an admin, an expired
token, a bigger budget. A clean report is only as good as that list is short; see
[reports.md](reports.md#what-a-scan-could-not-test).

## FA101

**A user can read another user's object.** The API lists an object for one user and not for the other, yet the other
user reads it by its id. This is what happens when an endpoint checks that the caller is signed in, but not whose object
they ask for.

Feintlane takes the ids from the API's own lists: for `GET /orders/{id}` it reads `GET /orders` as both users and picks
an id that only one of them sees, for each. It reports the endpoint only when all of this holds:

1. Each user reads the other's object and gets exactly the answer its owner gets.
2. The two objects' answers differ in more than their ids, so the endpoint neither ignores the id nor only repeats it.
3. The same request without credentials is refused, so the object is not public.

Asking both ways keeps an account that may read everyone's objects, such as support, from being reported. With more than
two users, every pair is tried until one proves the hole, within the request budget.

"Exactly the answer" is byte for byte. When an answer holds a field that changes on every read, such as a trace id or the
time, the owner reads their own object a second time, and only the JSON fields that changed between those two reads are
left out of the comparison; the finding names them. Anything else that differs, such as text hidden from the other
user, means no finding. Answers that are not JSON, or whose shape changes between two reads, are compared byte for byte
only.

Runs on `GET` endpoints with an id in their path, such as `/orders/{id}` or `/orders/{id}/invoice`, when the document
also has the list in front of it (`GET /orders`). The list is a JSON array, or an object with one array of objects in it.

For an object inside another, such as `/projects/{projectId}/issues/{issueId}`, every id needs its list in front of it
(`GET /projects`, then `GET /projects/{projectId}/issues`), up to three ids. Feintlane picks a project only one of the
users sees, and an issue the list under it shows that user. A project both users see says nothing about whose issue is
whose, so objects under it are not tested. A list under a parent is asked for once per user, however many endpoints read
from it. Paths whose first list only an admin may read, such as `/users/{userId}/orders/{id}`, are not tested.

Give two **ordinary** users who must not see each other's data, each with at least one object of their own: with one
user, or with empty lists, FA101 has nothing to compare and reports nothing. Users of the same team or tenant may be
allowed to read each other's objects, which looks the same as a hole from outside: take them from different tenants.

An endpoint that is meant for every signed-in user, while its list shows only the caller's own objects, also looks the
same as a hole from outside. Name it with `--shared`, such as `--shared "/articles/*"`, and FA101 leaves it out; every
other attack still runs on it.

Fix: look the object up by its id **and** the signed-in user, and answer 404 when it is not theirs. Do it in one place,
such as the query every endpoint uses, so a new endpoint cannot forget it.

## FA201

**The endpoint answers a request without credentials.** Your document says the endpoint needs credentials, and its
sample request sent with none got a 2xx answer.

Fix: check credentials on the endpoint, or on every endpoint by default and opt out where it is meant to be public. If
the endpoint is public, remove its security requirement from the document.

## FA202

**The endpoint accepts a token whose signature is not valid.** Feintlane takes your valid token, adds a claim
(`"feintlane": "forged"`) and replaces the signature with zeros. The endpoint refuses a request without credentials,
accepts your real token, and accepts the forged one too: anyone can write a token with any claims, any user's id
included.

Runs on endpoints that refuse a request without credentials (401 or 403) and accept your token.

Fix: validate the token's signature with your key before reading any claim. Use your platform's token validation, not
a decoder.

## FA203

**The endpoint accepts an expired token.** The endpoint refuses a request without credentials and accepts a token
whose `exp` claim is in the past: a stolen token never stops working.

Runs only when one identity's token has expired.

Fix: check `exp` (and `nbf`) when validating a token, with a small clock skew at most.

## FA204

**The endpoint accepts an unsigned token (alg none).** Feintlane takes the claims of your valid token, adds one, sets
the header to `{"alg":"none","typ":"JWT"}` and removes the signature. The endpoint accepts it: anyone can write a token
with any claims.

Runs on endpoints that refuse a request without credentials and accept your token.

Fix: accept only the algorithms you sign with, and never `none` in any spelling.

## FA501

**An ordinary user can call an admin endpoint.** The endpoint is meant for admins, yet an ordinary user gets the same
answer from it as the admin. This is what happens when an endpoint checks that the caller is signed in, but not what they
are allowed to do; often the button is hidden in the user interface and nothing else protects it.

Nothing in an OpenAPI document says which endpoints are for admins, so Feintlane does not guess:

- An endpoint with a path segment `admin`, such as `/admin/users`, is one.
- Name the others with `--admin-only`, such as `--admin-only "/reports/*"`.

It reports an endpoint only when all of this holds:

1. The admin gets a 2xx answer.
2. The same request without credentials is refused, so the endpoint is not public.
3. An ordinary user gets exactly the admin's answer. Their own data, or an empty list instead of a refusal, is not a
   finding.

For an endpoint that reads one object, such as `/admin/users/{id}`, Feintlane takes an id from the list in front of it as
the admin sees it. Runs on `GET` endpoints, when you give an admin and at least one ordinary user (`--auth` or
`--identity`). An answer that changes on every read never equals the admin's, so a hole there is missed.

Fix: check the role on the server, on the endpoint itself or on the whole group of admin endpoints, and refuse by default.

## FA801

**Any website can read the response with the visitor's credentials (CORS).** The sample request, sent with
`Origin: https://feintlane-origin-check.example.com`, got that origin back in `Access-Control-Allow-Origin` together
with `Access-Control-Allow-Credentials: true`. A page on any site can call the endpoint in a visitor's browser, with
their cookies, and read the answer.

Fix: allow credentials only for a fixed list of origins you trust; never echo the request's `Origin`.

## FA802

**The response lacks security headers.** The sample answer has no `X-Content-Type-Options: nosniff`, so a browser may
guess its type and run it as a script or a page. The evidence also names `Content-Security-Policy` and `Cache-Control`
when they are missing. FA802 sends no request of its own.

Fix: send `X-Content-Type-Options: nosniff` on every response; for an API, also
`Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` and `Cache-Control: no-store` on responses that
hold private data.

## FA803

**An error response shows a stack trace.** The sample answer, or the answer to the same request with every parameter
set to `feintlane-malformed`, holds at least two stack frames of .NET, Java, Node.js, PHP or Ruby, or a Python
traceback. It tells an attacker your code's structure, libraries and file paths.

Fix: answer errors with a short message or a problem document, and log the exception on the server.

## FA804

**TRACE echoes the request back (cross-site tracing).** A `TRACE` request to the endpoint's path, with a header
`X-Feintlane-Trace` holding a random value, got a 2xx answer that repeats the value: the server echoes requests,
headers and cookies included. Runs once per path and reports the endpoint as `TRACE <path>`.

Fix: turn `TRACE` off on the server and on every proxy in front of it.
