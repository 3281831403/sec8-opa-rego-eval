"""Public smoke tests for the Rego-style evaluator."""

from __future__ import annotations

from regoeval import (
    advance,
    check_condition,
    evaluate_policy,
    new_context,
    parse_policy,
    resolve_field,
)


def _policy(**over):
    raw = {
        "apiVersion": "rego-eval/1",
        "package": "authz.gate",
        "rules": [
            {
                "rule": "allow-admins",
                "effect": "allow",
                "priority": 10,
                "when": [{"field": "user.role", "op": "eq", "value": "admin"}],
            }
        ],
    }
    raw.update(over)
    return raw


def test_public_api_version_must_match_exactly() -> None:
    assert parse_policy(_policy()) is not None
    assert parse_policy(_policy(apiVersion="rego-eval/1x")) is None


def test_public_missing_path_is_not_found() -> None:
    resolved = resolve_field({"user": {"role": "admin"}}, "user.missing")
    assert resolved["found"] is False
    assert resolved["value"] is None


def test_public_existence_ignores_the_value() -> None:
    document = {"user": {"teams": []}}
    assert check_condition({"field": "user.teams", "op": "exists"}, document) is True
    assert check_condition({"field": "user.none", "op": "exists"}, document) is False


def test_public_ordering_is_numeric() -> None:
    document = {"input": {"count": 10}}
    assert check_condition({"field": "input.count", "op": "gt", "value": 9}, document) is True
    assert check_condition({"field": "input.count", "op": "gt", "value": 10}, document) is False


def test_public_unmatched_input_is_denied() -> None:
    policy = parse_policy(_policy())
    assert evaluate_policy(policy, {"user": {"role": "guest"}})["allowed"] is False
    assert evaluate_policy(policy, {"user": {"role": "guest"}})["reason"] == "no matching rule"