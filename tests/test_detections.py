from uuid import UUID

import pytest

from detection_lab import (
    ROOT,
    compile_rules,
    coverage_files,
    load_cases,
    load_rules,
    matched_rules,
)


RULES = load_rules()
CASES = load_cases()


@pytest.fixture(scope="module")
def queries():
    return compile_rules(RULES)


@pytest.mark.parametrize("case", CASES, ids=[case.label for case in CASES])
def test_exact_rule_matches(case, queries):
    observed = matched_rules(case, RULES, queries)
    assert observed == set(case.expected), (
        f"{case.label} ({case.source}): expected {sorted(case.expected)}; found {sorted(observed)}"
    )


def test_every_rule_has_unique_id_and_positive_and_negative_cases():
    names = {rule.name for rule in RULES}
    assert names == {case.suite for case in CASES}
    assert len({case.label for case in CASES}) == len(CASES)
    assert len({UUID(rule.rule_id) for rule in RULES}) == len(RULES)
    for case in CASES:
        assert set(case.expected) <= names, case.label
    for rule in RULES:
        suite = [case for case in CASES if case.suite == rule.name]
        assert any(rule.name in case.expected for case in suite), rule.name
        assert any(rule.name not in case.expected for case in suite), rule.name


def test_checked_in_attack_coverage_is_current():
    for filename, expected in coverage_files(RULES, CASES).items():
        path = ROOT / "docs" / filename
        assert path.read_text(encoding="utf-8") == expected, "Run python detection_lab.py"
