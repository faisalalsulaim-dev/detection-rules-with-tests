# Detection Rules with Tests

[![Detection tests](https://github.com/faisalalsulaim-dev/detection-rules-with-tests/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/faisalalsulaim-dev/detection-rules-with-tests/actions/workflows/tests.yml)

Five Sigma rules for Windows Security and AWS CloudTrail, backed by 28 synthetic events. The test suite converts the rules to SQLite with pySigma, runs the queries, and checks the exact set of rules that should match each event.

![Detection lab overview with five Sigma rules, 28 test events, and five ATT&CK mappings](docs/social-preview.png)

## ATT&CK coverage

Open the [coverage matrix](docs/attack-coverage.md) to see which rule, log source, and test cases support each mapping. Import the [Navigator layer](docs/attack-navigator.json) into [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) using **Open Existing Layer**.

The rules cover Windows Security log clearing, additions to local Administrators, scheduled task actions under the default Public profile, CloudTrail logging changes, and AWS root console sign-ins.

## Run the checks

Use Python 3.11 or later. From the repository root in a Python environment:

```text
python -m pip install -r requirements.txt
python -m pytest -q
python detection_lab.py --check
```

GitHub Actions runs the same checks on pushes and pull requests. A mismatch identifies the fixture, its telemetry source, the expected rule names, and the observed rule names.

## Test data

- Each [rule](rules/) has a same-named [fixture suite](fixtures/) with both matching and non-matching events. Fixture names describe the condition under test. The `expected` list contains rule filenames without `.yml`; an empty list expects no alerts.
- Windows fixtures use Security event IDs as integers, with EventData fields at the top level. CloudTrail fixtures retain nested objects. The harness flattens object keys to dotted names before loading each event into an in-memory `logs` table. The fixture's `source` controls which original Sigma log sources are evaluated.
- The cases include routine activity, rejected CloudTrail requests, a different Windows event channel, absent fields, and a directory name that resembles the task rule's target path. The logs are synthetic and contain fictional identities.

## Scope

These rules illustrate detection behavior on the included data. A matching signal can be legitimate when an administrator clears an audit log, provisions an account, or uses the AWS root user for an authorized task. Verify the originating identity, asset, and change context when triaging a match.

The task rule checks event 4698 and the literal command path shown in the rule. Its behavior depends on the collector retaining `TaskContent`. The CloudTrail logging rule assumes the collector preserves `errorCode` when present. Review field mappings and test with representative exports before using any rule in a SIEM.

## Add or revise a rule

1. Add or edit a YAML rule in `rules/`, including its source, fields, and ATT&CK tags.
2. Add matching and non-matching events to the corresponding JSON file in `fixtures/`. Include a near match that should be ignored.
3. Run `python detection_lab.py` to regenerate the coverage matrix and Navigator layer, then run the checks.

References: [Sigma rule specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html), [pySigma SQLite backend](https://github.com/SigmaHQ/pySigma-backend-sqlite), and [MITRE ATT&CK versions](https://attack.mitre.org/resources/versions/).
