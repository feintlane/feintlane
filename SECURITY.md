# Security

## Reporting a vulnerability

Please do not open a public issue for a security problem in Feintlane itself. Use **Report a vulnerability** under the
repository's *Security* tab (GitHub private vulnerability reporting), and include what you found, how to reproduce it
and the version or commit you tested.

This is a volunteer-maintained project. Reports are handled on a best-effort basis; there is no guaranteed response
time. Fixes are released for the latest version only.

A vulnerability that Feintlane found in **your** API is yours to fix: do not report it here, and do not paste its
report into an issue.

## Using Feintlane safely

- **Only on systems you may test.** Feintlane sends real attack traffic. Run it against your own systems or ones you
  have written permission to test.
- **Prefer a copy.** Run destructive checks against a throw-away instance (a container, a staging copy with fake data),
  never against production data.
- **Credentials.** The tokens you give Feintlane are used only for requests to the target you named. They are never
  written to a report, a log or a message, and they are masked before anything is sent to an AI model.
- **Reports are sensitive.** A report lists your endpoints, what is wrong with them and how to exploit it. Treat it like
  a secret: do not commit it, and keep it out of public CI logs and artifacts.
