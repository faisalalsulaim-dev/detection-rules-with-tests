# Detection Rules with Tests

[![Detection tests](https://github.com/faisalalsulaim-dev/detection-rules-with-tests/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/faisalalsulaim-dev/detection-rules-with-tests/actions/workflows/tests.yml)

Ten Sigma rules for Windows Security and AWS CloudTrail, backed by 63 synthetic events. The test suite converts the rules to SQLite with pySigma, runs the queries, and checks the exact set of rules that should match each event.

![Detection lab overview with ten Sigma rules, 63 test events, and nine ATT&CK techniques](docs/social-preview.png)

## ATT&CK coverage

Open the [coverage matrix](docs/attack-coverage.md) to see which rule, log source, and test cases support each mapping. Import the [Navigator layer](docs/attack-navigator.json) into [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) using **Open Existing Layer**.

On Windows, the rules cover Security log clearing, reduced audit policy, new user accounts, additions to local Administrators, services installed from user-writable paths, and scheduled tasks that run from the Public profile. On AWS, they cover stopped or deleted trails, trail configuration changes, new IAM access keys, and root console sign-ins.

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
- The cases include routine activity, rejected CloudTrail requests, a different Windows event channel, absent fields, and directory and variable names that resemble the target paths. The logs are synthetic and contain fictional identities.

## Scope

These rules illustrate detection behavior on the included data. A matching signal can be legitimate when an administrator clears an audit log, provisions an account, or uses the AWS root user for an authorized task. Verify the originating identity, asset, and change context when triaging a match.

The task rule checks event 4698 for the Public profile in the command or its arguments, written as a path or as `%PUBLIC%`. It misses short 8.3 names, paths assembled by a script, and tasks changed later through event 4702. Its behavior depends on the collector retaining `TaskContent`.

The CloudTrail configuration rule reports any successful `UpdateTrail` or `PutEventSelectors` call, including changes that add logging. The CloudTrail and IAM rules assume the collector preserves `errorCode` when present. Event 4720 also records domain accounts when it comes from a domain controller. Review field mappings and test with representative exports before using any rule in a SIEM.

## Add or revise a rule

1. Add or edit a YAML rule in `rules/`, including its source, fields, and ATT&CK tags.
2. Add matching and non-matching events to the corresponding JSON file in `fixtures/`. Include a near match that should be ignored.
3. Run `python detection_lab.py` to regenerate the coverage matrix and Navigator layer, then run the checks.

References: [Sigma rule specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html), [pySigma SQLite backend](https://github.com/SigmaHQ/pySigma-backend-sqlite), and [MITRE ATT&CK versions](https://attack.mitre.org/resources/versions/).

## License

[MIT](LICENSE)
