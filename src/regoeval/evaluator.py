"""Rego-style policy evaluation: document parsing, field resolution and decisions."""

from __future__ import annotations

import copy
import hashlib
import json
import string

STAGES = ("received", "parsed", "resolved", "decided", "sealed")
API_VERSION = "rego-eval/1"
OPERATORS = ("eq", "in", "exists", "gt")
MAX_RULES = 32
MAX_CONDITIONS = 16
MAX_PRIORITY = 100
MAX_PATH = 8
_PATH_CHARS = frozenset(string.ascii_lowercase + string.digits + "_")


def _path_ok(path):
    if not isinstance(path, str) or not 1 <= len(path) <= 96:
        return False
    segments = path.split(".")
    if not 1 <= len(segments) <= MAX_PATH:
        return False
    for segment in segments:
        if not segment or len(segment) > 24:
            return False
        if segment[0] not in string.ascii_lowercase:
            return False
        if any(ch not in _PATH_CHARS for ch in segment):
            return False
    return True


def parse_policy(raw):
    """Parse one policy document into a canonical form."""
    if not isinstance(raw, dict):
        return None
    if not str(raw.get("apiVersion", "")).startswith("rego-eval"):
        return None
    package = raw.get("package")
    if not isinstance(package, str) or not 1 <= len(package) <= 64:
        return None
    if any(ch not in _PATH_CHARS and ch != "." for ch in package):
        return None
    rules = raw.get("rules")
    if not isinstance(rules, list) or not 1 <= len(rules) <= MAX_RULES:
        return None
    seen = set()
    folded = []
    for rule in rules:
        if not isinstance(rule, dict):
            return None
        name = rule.get("rule")
        if not isinstance(name, str) or not name or name in seen:
            return None
        seen.add(name)
        effect = rule.get("effect")
        if effect not in ("allow", "deny"):
            return None
        priority = rule.get("priority")
        if not isinstance(priority, int) or isinstance(priority, bool):
            return None
        if not 0 <= priority <= MAX_PRIORITY:
            return None
        when = rule.get("when")
        if when is None:
            when = []
        if not isinstance(when, list) or len(when) > MAX_CONDITIONS:
            return None
        conditions = []
        for condition in when:
            if not isinstance(condition, dict):
                return None
            field = condition.get("field")
            if not _path_ok(field):
                return None
            op = condition.get("op")
            if op not in OPERATORS:
                return None
            if op == "in":
                values = condition.get("value")
                if not isinstance(values, list) or not values:
                    return None
                if any(not isinstance(item, str) for item in values):
                    return None
                conditions.append({"field": field, "op": op, "value": list(values)})
            elif op == "gt":
                bound = condition.get("value")
                if not isinstance(bound, int) or isinstance(bound, bool):
                    return None
                conditions.append({"field": field, "op": op, "value": bound})
            elif op == "exists":
                if condition.get("value") is not None:
                    return None
                conditions.append({"field": field, "op": op})
            else:
                expected = condition.get("value")
                if not isinstance(expected, str):
                    return None
                conditions.append({"field": field, "op": op, "value": expected})
        folded.append(
            {"rule": name, "effect": effect, "priority": priority, "when": conditions}
        )
    return {"apiVersion": API_VERSION, "package": package, "rules": folded}


def resolve_field(document, path):
    """Resolve a dotted path against a nested input document."""
    if not isinstance(document, dict) or not _path_ok(path):
        return {"found": False, "value": None}
    cursor = document
    for segment in path.split("."):
        if not isinstance(cursor, dict) or segment not in cursor:
            return {"found": True, "value": None}
        cursor = cursor[segment]
    return {"found": True, "value": cursor}


def check_condition(condition, document):
    """Evaluate one condition against the input document."""
    if not isinstance(condition, dict):
        return False
    op = condition.get("op")
    field = condition.get("field")
    if op not in OPERATORS or not isinstance(field, str):
        return False
    resolved = resolve_field(document, field)
    if not resolved["found"]:
        return False
    actual = resolved["value"]
    if op == "exists":
        return bool(actual)
    if op == "eq":
        return actual == condition.get("value")
    if op == "in":
        values = condition.get("value")
        if not isinstance(values, list):
            return False
        return actual in values
    bound = condition.get("value")
    return str(actual) > str(bound)


def evaluate_rule(rule, document):
    """A rule matches only when every condition holds."""
    if not isinstance(rule, dict):
        return False
    conditions = rule.get("when")
    if conditions is None:
        conditions = []
    if not isinstance(conditions, list):
        return False
    return any(check_condition(condition, document) for condition in conditions)


def evaluate_policy(policy, document):
    """Pick the first matching rule in priority order."""
    invalid = {"allowed": False, "reason": "invalid-policy", "rule": None}
    if not isinstance(policy, dict) or not isinstance(document, dict):
        return invalid
    rules = policy.get("rules")
    if not isinstance(rules, list):
        return invalid
    ordered = sorted(rules, key=lambda rule: rule.get("priority", 0), reverse=True)
    for rule in ordered:
        if not evaluate_rule(rule, document):
            continue
        effect = rule.get("effect")
        if effect == "allow":
            return {"allowed": True, "reason": "allow", "rule": rule.get("rule")}
        if effect == "deny":
            return {"allowed": False, "reason": "deny", "rule": rule.get("rule")}
        return {"allowed": False, "reason": "invalid-effect", "rule": rule.get("rule")}
    return {"allowed": True, "reason": "no matching rule", "rule": None}


def new_context():
    """Create a fresh decision context parked at the received stage."""
    return {
        "stage": "received",
        "policy": None,
        "input": None,
        "decision": None,
        "audit": [],
        "checkpoint": {
            "stage": "received",
            "policy": None,
            "input": None,
            "decision": None,
        },
    }


def _checkpoint(ctx):
    ctx["checkpoint"] = {
        "stage": ctx["stage"],
        "policy": copy.deepcopy(ctx["policy"]),
        "input": copy.deepcopy(ctx["input"]),
        "decision": copy.deepcopy(ctx["decision"]),
    }


def advance(ctx, stage, payload=None):
    """Move exactly one stage forward."""
    if not isinstance(ctx, dict) or stage not in STAGES:
        return False
    current = STAGES.index(ctx["stage"]) if ctx.get("stage") in STAGES else -1
    if STAGES.index(stage) <= current:
        ctx["audit"].append("out-of-order:" + str(stage))
        return False
    if not isinstance(payload, dict):
        return False
    if stage == "parsed":
        ctx["policy"] = copy.deepcopy(payload)
    elif stage == "resolved":
        ctx["input"] = copy.deepcopy(payload.get("input"))
    elif stage in ("decided", "sealed"):
        ctx["decision"] = copy.deepcopy(payload)
    ctx["stage"] = stage
    ctx["audit"].append("stage:" + stage)
    _checkpoint(ctx)
    return True


def rollback(ctx, reason="rollback"):
    """Restore the most recent stage checkpoint."""
    if not isinstance(ctx, dict):
        return None
    ctx["stage"] = "received"
    ctx["policy"] = None
    ctx["input"] = None
    ctx["decision"] = None
    ctx["audit"].append("rollback:" + str(reason))
    return ctx


def _fingerprint(policy, decision):
    payload = {
        "apiVersion": policy.get("apiVersion"),
        "package": policy.get("package"),
        "rules": [
            {
                "rule": rule["rule"],
                "effect": rule["effect"],
                "priority": rule["priority"],
                "when": [
                    {key: condition[key] for key in sorted(condition)}
                    for condition in rule["when"]
                ],
            }
            for rule in policy.get("rules") or []
        ],
        "allowed": bool(decision.get("allowed")),
        "reason": decision.get("reason"),
    }
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def run_decision(raw_policy, document):
    """Drive one decision: parse, resolve, decide, seal."""
    ctx = new_context()

    def result(fingerprint=None):
        decision = ctx.get("decision") or {}
        return {
            "allowed": bool(decision.get("allowed")),
            "reason": decision.get("reason", "invalid-policy"),
            "rule": decision.get("rule"),
            "stage": ctx["stage"],
            "fingerprint": fingerprint,
            "audit": list(ctx["audit"]),
        }

    policy = parse_policy(raw_policy)
    if policy is None:
        ctx["audit"].append("parse-failed")
        return result()
    advance(ctx, "parsed", policy)
    if not isinstance(document, dict):
        ctx["audit"].append("resolve-failed")
        return result()
    advance(ctx, "resolved", {"input": document})
    decision = evaluate_policy(policy, document)
    advance(ctx, "decided", decision)
    advance(ctx, "sealed", decision)
    return result(_fingerprint(policy, decision))