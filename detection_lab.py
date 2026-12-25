import argparse
from contextlib import closing
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sqlite3

import yaml


ROOT = Path(__file__).resolve().parent
ATTACK_RELEASE = "20.1"
ATTACK_TAG = re.compile(r"attack\.(t\d{4}(?:\.\d{3})?)")
TACTIC_TAG = re.compile(r"attack\.([a-z_]+)")


@dataclass(frozen=True)
class Rule:
    path: Path
    title: str
    rule_id: str
    source: str
    fields: tuple[str, ...]
    technique: str
    tactics: tuple[str, ...]

    @property
    def name(self) -> str:
        return self.path.stem


@dataclass(frozen=True)
class Case:
    suite: str
    name: str
    source: str
    event: dict
    expected: tuple[str, ...]

    @property
    def label(self) -> str:
        return f"{self.suite}: {self.name}"


def load_rules(root: Path = ROOT) -> list[Rule]:
    rules = []
    for path in sorted((root / "rules").glob("*.yml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        techniques = [
            match[1].upper() for tag in data["tags"] if (match := ATTACK_TAG.fullmatch(tag))
        ]
        tactics = [
            match[1].replace("_", "-") for tag in data["tags"] if (match := TACTIC_TAG.fullmatch(tag))
        ]
        if len(techniques) != 1 or not tactics:
            raise ValueError(f"{path.name}: specify one ATT&CK technique and at least one tactic")
        logsource = data["logsource"]
        rules.append(Rule(
            path=path,
            title=data["title"],
            rule_id=data["id"],
            source=f'{logsource["product"]}/{logsource["service"]}',
            fields=tuple(data["fields"]),
            technique=techniques[0],
            tactics=tuple(tactics),
        ))
    if not rules:
        raise ValueError("No Sigma rules found")
    return rules


def load_cases(root: Path = ROOT) -> list[Case]:
    cases = []
    for path in sorted((root / "fixtures").glob("*.json")):
        records = json.loads(path.read_text(encoding="utf-8"))
        for record in records:
            cases.append(Case(
                suite=path.stem,
                name=record["name"],
                source=record["source"],
                event=record["event"],
                expected=tuple(record["expected"]),
            ))
    if not cases:
        raise ValueError("No detection fixtures found")
    return cases


def flatten_event(event: dict, prefix: str = "") -> dict:
    fields = {}
    for key, value in event.items():
        name = f"{prefix}.{key}" if prefix else key
        if isinstance(value, dict):
            children = flatten_event(value, name)
        else:
            children = {name: value}
        if fields.keys() & children.keys():
            raise ValueError(f"Duplicate flattened field under {name!r}")
        fields.update(children)
    return fields


def compile_rules(rules: list[Rule]) -> dict[str, str]:
    from sigma.backends.sqlite import sqliteBackend
    from sigma.collection import SigmaCollection

    backend = sqliteBackend()
    queries = {}
    for rule in rules:
        collection = SigmaCollection.from_yaml(rule.path.read_text(encoding="utf-8"))
        statements = backend.convert(collection)
        if len(statements) != 1:
            raise ValueError(f"{rule.path.name}: expected a single SQLite statement")
        queries[rule.name] = statements[0]
    return queries


def quoted_column(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def matched_rules(case: Case, rules: list[Rule], queries: dict[str, str]) -> set[str]:
    candidates = [rule for rule in rules if rule.source == case.source]
    if not candidates:
        return set()

    event = flatten_event(case.event)
    columns = sorted(set(event).union(*(rule.fields for rule in candidates)))
    schema = ", ".join(quoted_column(column) + " COLLATE NOCASE" for column in columns)
    placeholders = ", ".join("?" for _ in columns)
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute(f"CREATE TABLE logs ({schema})")
        db.execute(f"INSERT INTO logs VALUES ({placeholders})", tuple(event.get(key) for key in columns))
        return {
            rule.name for rule in candidates
            if db.execute(queries[rule.name]).fetchone() is not None
        }


def coverage_files(rules: list[Rule], cases: list[Case]) -> dict[str, str]:
    rows = [
        "# MITRE ATT&CK coverage",
        "",
        f"Enterprise ATT&CK {ATTACK_RELEASE}. Each row shows one tested signal and its intended tactic mappings.",
        "Counts refer to synthetic fixture expectations.",
        "",
        "| Technique | Rule | Log source | Tactics | Match | No match |",
        "| --- | --- | --- | --- | ---: | ---: |",
    ]
    techniques = {}
    for rule in sorted(rules, key=lambda rule: (rule.technique, rule.name)):
        suite = [case for case in cases if case.suite == rule.name]
        positive = sum(rule.name in case.expected for case in suite)
        negative = len(suite) - positive
        attack_url = "https://attack.mitre.org/techniques/" + rule.technique.replace(".", "/") + "/"
        tactic_names = ", ".join(tactic.replace("-", " ").title() for tactic in rule.tactics)
        rows.append(
            f"| [{rule.technique}]({attack_url}) | [{rule.title}](../rules/{rule.path.name}) | "
            f"`{rule.source}` | {tactic_names} | {positive} | {negative} |"
        )
        comment = f"{rule.title}. {positive} expected matches and {negative} expected non-matches."
        for tactic in rule.tactics:
            key = (rule.technique, tactic)
            if key in techniques:
                techniques[key]["comment"] += f" {comment}"
                continue
            techniques[key] = {
                "techniqueID": rule.technique,
                "tactic": tactic,
                "color": "#157a75",
                "comment": comment,
                "enabled": True,
                "showSubtechniques": False,
                "links": [{"label": "MITRE technique", "url": attack_url}],
            }

    layer = {
        "name": "Detection Rules with Tests",
        "domain": "enterprise-attack",
        "description": "Signals with synthetic event fixtures for Windows Security and AWS CloudTrail.",
        "versions": {"attack": ATTACK_RELEASE.split(".")[0], "navigator": "5.3.2", "layer": "4.5"},
        "techniques": list(techniques.values()),
        "legendItems": [{"label": "Mapped signal with positive and negative fixtures", "color": "#157a75"}],
    }
    return {
        "attack-coverage.md": "\n".join(rows) + "\n",
        "attack-navigator.json": json.dumps(layer, indent=2) + "\n",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate ATT&CK coverage for the detection lab.")
    parser.add_argument("--check", action="store_true", help="Check the checked-in files for stale coverage")
    options = parser.parse_args()
    outputs = coverage_files(load_rules(), load_cases())
    docs = ROOT / "docs"
    if options.check:
        stale = [
            name for name, content in outputs.items()
            if not (docs / name).is_file() or (docs / name).read_text(encoding="utf-8") != content
        ]
        if stale:
            parser.exit(1, f"Stale coverage files: {', '.join(stale)}. Run python detection_lab.py.\n")
        print("ATT&CK coverage files are current.")
    else:
        docs.mkdir(exist_ok=True)
        for name, content in outputs.items():
            (docs / name).write_text(content, encoding="utf-8", newline="\n")
            print(f"Updated docs/{name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
