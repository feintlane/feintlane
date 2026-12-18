# Findings

A finding is a hole Feintlane proved. Code decided it, not a model: a deterministic check saw something in the API's
answer that only a vulnerable endpoint gives. Feintlane reports nothing it could not prove.

## What a finding holds

| Field | Example | Meaning |
| --- | --- | --- |
| `AttackId` | `FA201` | The attack that found it: `FA` and three digits, the first being the OWASP category (`FA2xx` is API2). An id never changes meaning. |
| `Title` | The endpoint answers a request without credentials. | What is wrong. |
| `Risk` | `BrokenAuthentication` | The [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/) category. |
| `Severity` | `High` | From `Info` to `Critical`: how much harm the hole lets an attacker do. |
| `Endpoint` | `GET /invoices` | The method and path as your OpenAPI document writes them. |
| `Identity` | `anonymous` | Who the proving request was sent as: `anonymous`, `default` (`--auth`) or a name given with `--identity`. |
| `Evidence` | The API answered 200 and returned the invoices. | What the check saw. |
| `Proof` | | The request as a `curl` command, and the start of the answer. |

## Running the proof

`Proof.Curl` sends the same request again: the same method, URL, headers and body. It is written for a POSIX shell
(sh, bash, zsh; on Windows, use WSL or Git Bash). It never holds your credentials: it reads each from an environment
variable named after the identity, listed in `Proof.Variables`.

```bash
export FEINTLANE_ALICE='<alice'"'"'s token, without "Bearer">'
curl -i 'http://localhost:5080/orders/42' -A 'Feintlane/0.1.0 (+https://github.com/feintlane/feintlane)' -H 'Authorization: Bearer '"$FEINTLANE_ALICE"
```

| The identity's credential is | The variable holds |
| --- | --- |
| `Bearer <token>`, `Basic <credentials>` or a bare token | the token or credentials, without the scheme |
| `header:<Name>=<value>` | the header's value |
| `query:<name>=<value>` | the value, URL-encoded |
| `cookie:<name>=<value>` | the cookie's value |

The command reads the same variables for an identity given by its name alone, such as `--identity alice`
([cli.md](cli.md)): with a bare token in `FEINTLANE_ALICE`, the scan and its proofs share it.

Some attacks send a request built from one of your credentials, such as a token with its claims changed. The header of
a JSON Web Token is the same for every user and is shown; any other part of your credential in the request is shown as
`****`, and `Proof.CurlIsComplete` is then `false`: the command shows the request, but you have to put those parts back
to send it. The tokens Feintlane forges (see [attacks.md](attacks.md)) keep only the header of yours, so their proofs
run as they are.

## What a finding never shows

- Your credentials. They are replaced by their variable in the command, and by `${FEINTLANE_<NAME>}` or `****` where
  they appear anywhere else, for example in a response that echoes your request back.
- Cookie values the API sets. `Set-Cookie` shows the cookie's name and attributes, and `****` for its value.
- More of the response than the start: at most 2,000 characters of a text body. A binary body is described by its size,
  not shown.

A report still describes how to break into your API. Keep it where you keep other security findings, and do not
publish it.
