"""Checks a scan of the sample API: it found every marked hole and nothing else, every proof runs, and it says it could
not test exactly what a scan in the tests could not.

Usage: check-sample-scan.py <report.json> <expected-findings.json> <expected-untested.json>

Each proof's curl command is run with real curl, with the identities' credentials in the variables the report names,
and must get the status code the report recorded. Credentials come from FEINTLANE_AUTH,
FEINTLANE_BOB_TOKEN, FEINTLANE_ADMIN_TOKEN and FEINTLANE_EXPIRED_TOKEN.
"""

import json
import os
import subprocess
import sys

# The identity a proof variable belongs to, and the environment variable its credential is read from.
CREDENTIALS = {
    "FEINTLANE_DEFAULT": "FEINTLANE_AUTH",
    "FEINTLANE_BOB": "FEINTLANE_BOB_TOKEN",
    "FEINTLANE_ADMIN": "FEINTLANE_ADMIN_TOKEN",
    "FEINTLANE_EXPIRED": "FEINTLANE_EXPIRED_TOKEN",
}


def main(report_path, expected_path, untested_path):
    with open(report_path, encoding="utf-8") as file:
        report = json.load(file)
    with open(expected_path, encoding="utf-8") as file:
        expected = json.load(file)
    with open(untested_path, encoding="utf-8") as file:
        expected_untested = json.load(file)

    problems = []
    if not report["succeeded"] or not report["complete"]:
        problems.append(f"the scan did not finish: {report.get('errors')}")

    found = {(f["attackId"], f["endpoint"]) for f in report.get("findings", [])}
    wanted = {(f["attack"], f"{f['method']} {f['path']}") for f in expected["findings"]}
    problems += [f"missed {attack} {endpoint}" for attack, endpoint in sorted(wanted - found)]
    problems += [f"false finding {attack} {endpoint}" for attack, endpoint in sorted(found - wanted)]

    for finding in report.get("findings", []):
        name = f"{finding['attackId']} {finding['endpoint']}"
        proof = finding["proof"]
        if not proof["curlIsComplete"]:
            problems.append(f"{name}: the proof is not complete")
            continue

        environment = dict(os.environ)
        for variable in proof["variables"]:
            credential = os.environ[CREDENTIALS[variable["name"]]]
            environment[variable["name"]] = credential.split(" ", 1)[1]

        run = subprocess.run(["sh", "-c", proof["curl"]], env=environment, capture_output=True, text=True, timeout=30)
        status_line = run.stdout.splitlines()[0] if run.stdout else ""
        status = status_line.split(" ")[1] if status_line.startswith("HTTP/") else "none"
        if run.returncode != 0 or status != str(proof["statusCode"]):
            problems.append(f"{name}: the proof got {status} (curl exit {run.returncode}), the report says {proof['statusCode']}")
        else:
            print(f"ok  {name}: the proof got {status} again")

    # The packed tool, over sockets, must see the API as the tests see it in process.
    untested = {(u["attackId"], u["reason"], e) for u in report.get("notTested", []) for e in u["endpoints"]}
    wanted_untested = {(u["attack"], u["reason"], e) for u in expected_untested["notTested"] for e in u["endpoints"]}
    problems += [f"not tested, and not expected: {a} {r} {e}" for a, r, e in sorted(untested - wanted_untested)]
    problems += [f"expected as not tested, but it was not named: {a} {r} {e}" for a, r, e in sorted(wanted_untested - untested)]

    for problem in problems:
        print(f"::error::{problem}")
    print(f"{len(found)} findings, {len(wanted)} expected; {len(untested)} not tested, {len(wanted_untested)} expected; {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2], sys.argv[3]))
