# The `feintlane` command

```bash
dotnet tool install --global Feintlane.Cli --prerelease
feintlane scan --spec <document> --target <url> [options]
```

Run it only against systems you own or are allowed in writing to test.

## `feintlane scan`

Reads the API's OpenAPI document, attacks every endpoint, prints what it proved and exits with a code your pipeline can
act on.

```bash
feintlane scan --spec http://localhost:5080/openapi/v1.json --target http://localhost:5080
```

| Option | Default | Use it to |
| --- | --- | --- |
| `--spec <path-or-url>` | (required) | Name the OpenAPI document, in JSON: a file, or the URL the API serves it at. |
| `--target <url>` | (required) | Name the API's base URL. Every request goes there and nowhere else. |
| `--auth <credential>` | `FEINTLANE_AUTH`, else none | Give the identity `default` a credential, for the attacks that need a signed-in user. |
| `--identity <name>[=<credential>]` | none | Add an identity; repeat for more. The name alone reads the credential from the environment: `bob` from `FEINTLANE_BOB`. A second user tests whether one user can read the other's objects; an expired token, such as under the name `expired`, tests that expired tokens are refused. |
| `--admin <name>[=<credential>]` | none | Add an admin, given like `--identity`, to test whether the ordinary users of `--auth` and `--identity` can call the admin's endpoints: those with `admin` in their path, and those of `--admin-only`. Give a different account than theirs. |
| `--admin-only <path>` | none | Name a path only an admin may call when `admin` is not in it, as the document writes it, with `*` for anything: `"/reports/*"`. Repeat for more, and keep the quotes, or your shell may expand the `*`. |
| `--shared <path>` | none | Name a path every signed-in user may read on purpose, although its list shows each user only their own objects, as the document writes it, with `*` for anything: `"/articles/*"`. The attack that reads another user's object (FA101) leaves it out. Repeat for more. |
| `--i-own-this-target` | off | Confirm you may test a target that is not this machine or a private network. |
| `--mode safe\|full` | `safe` | Send methods that change data too (`full`). Only against a copy you can throw away. |
| `--budget <requests>` | 1000 | Allow more requests for a large API, or fewer for a fragile one. |
| `--concurrency <requests>` | 4 | Send fewer requests at once to an API that limits connections. |
| `--timeout <seconds>` | 10 | Wait longer for a slow API. |
| `--fail-on <severity>` | `low` | Choose the least severe finding that fails the command: `info`, `low`, `medium`, `high`, `critical`, or `never`. |
| `--json <file>` | none | Also write the full report as JSON. |
| `--sarif <file>` | none | Also write the report as SARIF 2.1.0, for GitHub code scanning. |

A credential is `Bearer <token>`, `Basic <credentials>`, a bare token (sent as `Bearer`), `header:<Name>=<value>`,
`query:<name>=<value>` or `cookie:<name>=<value>`.

**Keep credentials off the command line.** A command-line argument can show in your shell history and in the process
list. Leave `--auth` out and set `FEINTLANE_AUTH` instead, and give `--identity` and `--admin` a name alone. Each name
reads its own variable: `FEINTLANE_` and the name in capitals, with `_` for `-`.

```bash
export FEINTLANE_AUTH="Bearer <alice's token>"
export FEINTLANE_BOB="<bob's token>"
export FEINTLANE_ADMIN="<the admin's token>"
feintlane scan --spec openapi.json --target http://localhost:5080 --identity bob --admin admin
```

The `curl` command that proves a finding reads the same variables, so with a bare token in `FEINTLANE_BOB`, as above, a
proof sent as bob runs as it is. A variable may hold any form of credential, but a proof wants only its secret part, and
the identity of `--auth` is named `default`, so its proofs read `FEINTLANE_DEFAULT`: the report says what to put in each
variable (see [findings.md](findings.md#running-the-proof)). A name whose variable is missing or empty stops the
command before the first request (`FL6004`), so a secret missing from a CI job does not pass for a clean scan.

The report goes to the console; `--json` and `--sarif` write it to files as well, and only there. Their formats are in
[reports.md](reports.md). After the findings, the report says which attacks could not run on which endpoints, why, and
what to give so they do, such as a second user or a bigger budget. A cancelled scan (Ctrl+C) stops sending at once and
still prints and writes the findings it proved.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The scan ran and found nothing at or above `--fail-on`. |
| 1 | The scan ran and found at least one hole at or above `--fail-on`. |
| 2 | The scan could not run, or a report could not be written: a mistake on the command line, an option out of range, a document that cannot be read, a target that answered nothing. The error and its fix are printed; codes are listed in [errors.md](errors.md). |
| 130 | The scan was cancelled. The reports hold what it proved before. |

## In GitHub Actions

Scan the API your workflow starts, fail the job on findings, and show them in code scanning:

```yaml
- name: Scan the API
  env:
    FEINTLANE_AUTH: ${{ secrets.TEST_USER_TOKEN }}
    FEINTLANE_BOB: ${{ secrets.SECOND_TEST_USER_TOKEN }}
  run: |
    dotnet tool install --global Feintlane.Cli --prerelease
    feintlane scan --spec openapi.json --target http://localhost:5080 \
      --identity bob --sarif feintlane.sarif

- name: Show findings in code scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: feintlane.sarif
```

Give `--spec` as a path relative to the repository root, so each alert points at its path in your document. A SARIF
report is uploaded to your own repository's code scanning; keep it out of public artifacts.
