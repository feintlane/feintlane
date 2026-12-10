# Public OpenAPI documents

Documents from the OpenAPI Initiative's examples, used to check that Feintlane reads real-world documents in every
version it supports.

| File | Version | Source |
| --- | --- | --- |
| `swagger-2.0-petstore-expanded.json` | Swagger 2.0 | `examples/v2.0/json/petstore-expanded.json` |
| `openapi-3.0-uspto.json` | OpenAPI 3.0 | `examples/v3.0/uspto.json` |
| `openapi-3.1-tictactoe.json` | OpenAPI 3.1 | `examples/v3.1/tictactoe.json` |

Source: [OAI/learn.openapis.org](https://github.com/OAI/learn.openapis.org) at commit
`e2a7747e4483544babff9210c1ac98e8ff667fae`, by the OpenAPI Initiative, licensed under the
[Creative Commons Attribution 4.0 International License](https://creativecommons.org/licenses/by/4.0/).

Changes: every host name in a URL or an email address, and the Swagger 2.0 `host`, is replaced by `example.com` or one
of its subdomains, because no real host may appear in this repository's tests. Nothing else is changed.
