# Errors

Every error Feintlane reports has a code: `FL1xxx` comes from the engine, `FL6xxx` from the `feintlane` command. A code
never changes meaning and is never reused, so a script may depend on it; the wording of a message may change.

A message says what went wrong and how to fix it. It never holds a token, a password, a header value or a response
body; a URL appears without its query string, where keys and tokens travel.

## Reading the OpenAPI document

| Code | Error | Cause | Fix |
| --- | --- | --- | --- |
| `FL1001` | The document file does not exist | No file at the path given with `--spec`. | Check the path, or give the document's URL instead. |
| `FL1002` | The document is too large | The document is larger than 16 MiB, the most Feintlane reads. Real API documents are a few MiB at most, so the path or URL most likely points at another file. | Point `--spec` at the API's OpenAPI document. |
| `FL1003` | The document is not JSON | Feintlane reads OpenAPI documents in JSON. YAML is not read, because a YAML document can expand to many times its size. | Give the JSON form: most frameworks serve both (`/openapi/v1.json`, `/swagger/v1/swagger.json`, `/v3/api-docs`, `/openapi.json`). Otherwise convert the YAML to JSON. |
| `FL1004` | The document could not be read | The JSON is not a Swagger 2.0 or OpenAPI 3.0 or 3.1 document, for example because it has no `openapi` or `swagger` field. The message gives the reader's reason and where in the document it found the problem. | Check that `--spec` points at the OpenAPI document, then fix the document at the place the message names. |
| `FL1005` | The OpenAPI version is not supported | The document declares a version Feintlane does not read. | Give a Swagger 2.0 or OpenAPI 3.0 or 3.1 document. |
| `FL1006` | The document describes no operations | The document has no paths, or its paths have no operations, so there is nothing to scan. | Check that `--spec` points at the API's full document and not at an empty or partial one. |
| `FL1007` | The document could not be downloaded | The server answered the request for the document with an error status, such as 404 or 401. | Check the URL, and that the API is running and serves its document there. |
| `FL1008` | The document URL redirects | The server answered with a redirect. Feintlane never follows a redirect, so that it never sends a request to a host you did not name. | Give the URL the redirect points to. |
| `FL1020` | The document did not arrive in time | The server at the `--spec` URL took more than 60 seconds to send the document: the API is not running, is still starting, or is too slow to serve it. | Check that the API is running and serves its document at that URL, or save the document to a file and give its path with `--spec`. |
| `FL1021` | The document's server could not be reached | The connection to the `--spec` URL failed: the API is not running, the host or port is wrong, or the name does not resolve. The kind of failure is named; nothing else from the network error is shown. | Check that the API is running and the URL is right, or save the document to a file and give its path with `--spec`. |

## Identities and the target

| Code | Error | Cause | Fix |
| --- | --- | --- | --- |
| `FL1009` | A credential could not be read | The credential given with `--auth`, `--identity` or `--admin` is empty, or not in one of the forms Feintlane reads. The message names the identity, never the credential. | Give it as `Bearer <token>`, `Basic <credentials>`, a bare token (sent as a bearer token), `header:<Name>=<value>`, `query:<name>=<value>` or `cookie:<name>=<value>`. |
| `FL1010` | An identity has no usable name | An `--identity` or `--admin` value has no `<name>=` in front of its credential, or the name is not 1 to 32 letters, digits, `-` or `_`, or it is `anonymous`, which Feintlane always uses itself. | Give each identity as `<name>=<credential>`, such as `alice=Bearer <token>`. |
| `FL1011` | An identity name is given twice | Two identities have the same name, ignoring case. `--auth` uses the name `default`. | Give each identity a name of its own. |
| `FL1023` | The admin is also an ordinary user | `--admin` has the same credential as `--auth` or an `--identity`, so every admin endpoint would look open to ordinary users. | Give `--admin` an admin's credential, and `--auth` or `--identity` an ordinary user's. |
| `FL1024` | A path pattern is not a path | An `--admin-only` or `--shared` value is empty or does not start with `/` or `*`. The message names the option and gives the value's position, not the value. | Give a path as the OpenAPI document writes it, such as `/reports/*` or `/users/{id}/roles`. |
| `FL1025` | Admin-only paths without an admin | `--admin-only` is given and `--admin` is not, so there is nobody to compare the ordinary users with. | Give an admin with `--admin <name>=<credential>`, or leave `--admin-only` out. |
| `FL1026` | A path pattern matches nothing | No path in the document matches an `--admin-only` or `--shared` pattern, often because of a typing mistake or a base path in front of it. Nothing was attacked, as the pattern would do nothing without a word. The message names the option. | Write the path as the document does, without the base path of its server. Case does not matter. |
| `FL1012` | The target is not a plain http URL | `--target` is not an absolute `http` or `https` URL, or it has a user name, password, query or fragment. The message does not repeat it, as it may hold a password. | Give the API's base URL, such as `http://localhost:5080` or `https://staging.example.com/api`. |
| `FL1013` | The target needs your confirmation | The target is not this machine (`localhost`, a loopback address) or a private network address. Host names are not resolved, so a name that points at a private address still counts as public. | Scan only systems you own or are allowed in writing to test, and confirm that with `--i-own-this-target`. |

## Sending requests

| Code | Error | Cause | Fix |
| --- | --- | --- | --- |
| `FL1014` | The request budget is out of range | The most requests a scan may send must be 1 to 100,000. The default, 1,000, is one a small production API survives. | Leave `--budget` out, or give a number in the range. |
| `FL1015` | The number of requests at once is out of range | It must be 1 to 32. The default is 4. | Leave `--concurrency` out, or give a number in the range. |
| `FL1016` | The request timeout is out of range | It must be 1 second to 2 minutes. The default is 10 seconds. | Leave `--timeout` out, or give a value in the range. |
| `FL1017` | The HTTP handler follows redirects | A handler given to the engine, such as an `HttpClientHandler` or `SocketsHttpHandler` with its default settings, followed a redirect. Feintlane must see every redirect, or a scan could reach a host you did not name. | Set `AllowAutoRedirect = false` on the handler. |
| `FL1018` | A request would leave the target | An attack built a request that does not start at the target, and Feintlane refused to send it. This is a bug in Feintlane. | Report it at https://github.com/feintlane/feintlane/issues with the attack id; leave out tokens and responses. |
| `FL1022` | The target answered nothing | Every request of the scan timed out or failed, so nothing was attacked and a clean report would be wrong. | Check that the API is running at `--target` and that this machine can reach it. If it is slow, raise `--timeout`. |

## Findings

| Code | Error | Cause | Fix |
| --- | --- | --- | --- |
| `FL1019` | A finding without an answer | An attack reported a finding for a request the API never answered (it timed out, failed, or was not sent), and Feintlane refused it: a finding needs a response that proves it. This is a bug in Feintlane. | Report it at https://github.com/feintlane/feintlane/issues with the attack id; leave out tokens and responses. |

## The command

| Code | Error | Cause | Fix |
| --- | --- | --- | --- |
| `FL6001` | A report could not be written | The file given with `--json` or `--sarif` could not be created: its folder does not exist, or you may not write there. The scan's text report was still printed. | Give a path in a folder that exists and that you may write to. |
| `FL6002` | Two reports in one file | `--json` and `--sarif` name the same file, so one report would overwrite the other. Nothing was scanned. | Give each report a file of its own. |
| `FL6003` | An argument is not recognized | Something on the command line is not an option or a value of one, often a credential with a space typed without quotes (`--auth Bearer <token>`). Its position is shown, never its value, in case it is part of a credential. Nothing was scanned. | Put a credential with a space in quotes, as in `--auth "Bearer <token>"`, or better, set `FEINTLANE_AUTH`. Check the spelling of the options with `feintlane scan --help`. |
| `FL6004` | A name without a credential | `--identity` or `--admin` is given a name alone, such as `bob`, and the environment variable that goes with it, `FEINTLANE_BOB`, is missing or empty. Or a credential is given without `<name>=` in front of it. Which one it is (the second `--identity`, say) is shown, never what was typed, in case it is part of a credential. Nothing was scanned. | Set the variable: `FEINTLANE_` and the name in capitals, with `_` for `-`. In a CI job, check that the secret exists and reaches the step. Or give `<name>=<credential>`. |
