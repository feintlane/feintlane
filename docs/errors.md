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
