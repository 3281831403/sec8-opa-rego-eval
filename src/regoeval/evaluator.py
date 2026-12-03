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
    """A dotted path: 1-8 non-empty segments, each starting with a letter.

    Every character after the first must be a lowercase letter, a digit or
    an underscore, so uppercase letters, dots inside a segment and empty
    segments are all rejected.
    """
    if not isinstance(path, str):
        return False
    segments = path.split(".")
    if not 1 <= len(segments) <= MAX_PATH:
        return False
    for segment in segments:
        if not segment:
            return False
        if segment[0] not in string.ascii_lowercase:
            return False
        if any(ch not in _PATH_CHARS for ch in segment):
            return False
    return True


def _package_ok(package):
    """A dot-separated name made only of lowercase letters, digits and _."""
    if not isinstance(package, str):
        return False
    for segment in package.split("."):
        if not segment:
            return False
        if any(ch not in _PATH_CHARS for ch in segment):
            return False
    return True


def parse_policy(raw):
    """Parse one policy document into a canonical form."""
    if not isinstance(raw, dict):
        return None
    if raw.get("apiVersion") != API_VERSION:
        return None
    package = raw.get("package")
    if not _package_ok(package):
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
        # An illegal effect still parses; if such a rule matches, the
        # decision denies it with an "invalid-effect" reason.
        effect = rule.get("effect")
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
                # "exists" must not carry a value at all, not even null.
                if "value" in condition:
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
    """Resolve a dotted path against a nested input document.

    A segment missing from the document, or a non-object encountered part
    way along the path, means "not found". Values such as zero, the empty
    string and the empty list are still present values.
    """
    if not isinstance(document, dict) or not _path_ok(path):
        return {"found": False, "value": None}
    cursor = document
    for segment in path.split("."):
        if not isinstance(cursor, dict) or segment not in cursor:
            return {"found": False, "value": None}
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
        # Resolution succeeded, so the field exists whatever its value is.
        return True
    if op == "eq":
        return actual == condition.get("value")
    if op == "in":
        values = condition.get("value")
        if not isinstance(values, list):
            return False
        return actual in values
    bound = condition.get("value")
    if isinstance(actual, bool) or not isinstance(actual, (int, float)):
        return False
    if isinstance(bound, bool) or not isinstance(bound, (int, float)):
        return False
    return actual > bound


def evaluate_rule(rule, document):
    """A rule matches only when every condition holds; no conditions match."""
    if not isinstance(rule, dict):
        return False
    conditions = rule.get("when")
    if conditions is None:
        conditions = []
    if not isinstance(conditions, list):
        return False
    return all(check_condition(condition, document) for condition in conditions)


def evaluate_policy(policy, document):
    """Pick the first matching rule in ascending priority order."""
    invalid = {"allowed": False, "reason": "invalid-policy", "rule": None}
    if not isinstance(policy, dict) or not isinstance(document, dict):
        return invalid
    rules = policy.get("rules")
    if not isinstance(rules, list):
        return invalid
    # Ascending priority; the sort is stable, so rules sharing a priority
    # keep their writing order. The first match stops the scan.
    ordered = sorted(rules, key=lambda rule: rule.get("priority", 0))
    for rule in ordered:
        if not evaluate_rule(rule, document):
            continue
        effect = rule.get("effect")
        if effect == "allow":
            return {"allowed": True, "reason": "allow", "rule": rule.get("rule")}
        if effect == "deny":
            return {"allowed": False, "reason": "deny", "rule": rule.get("rule")}
        return {"allowed": False, "reason": "invalid-effect", "rule": rule.get("rule")}
    return {"allowed": False, "reason": "no matching rule", "rule": None}


def _initial_state():
    return {"stage": "received", "policy": None, "input": None, "decision": None}


def new_context():
    """Create a fresh decision context parked at the received stage."""
    return {
        "stage": "received",
        "policy": None,
        "input": None,
        "decision": None,
        "audit": [],
        "checkpoint": copy.deepcopy(_initial_state()),
        "checkpoints": [_initial_state()],
    }


def _checkpoint(ctx):
    snapshot = {
        "stage": ctx["stage"],
        "policy": copy.deepcopy(ctx["policy"]),
        "input": copy.deepcopy(ctx["input"]),
        "decision": copy.deepcopy(ctx["decision"]),
    }
    ctx["checkpoint"] = copy.deepcopy(snapshot)
    ctx.setdefault("checkpoints", []).append(snapshot)


def advance(ctx, stage, payload=None):
    """Move exactly one stage forward; skips and replays are out of order."""
    if not isinstance(ctx, dict) or stage not in STAGES:
        return False
    current = STAGES.index(ctx["stage"]) if ctx.get("stage") in STAGES else -1
    target = STAGES.index(stage)
    if current < 0 or target != current + 1:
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
    """Restore the most recent successful stage checkpoint.

    A sealed decision is never rewritten by a later rollback.
    """
    if not isinstance(ctx, dict):
        return None
    ctx["audit"].append("rollback:" + str(reason))
    if ctx.get("stage") == "sealed":
        return ctx
    checkpoints = ctx.setdefault("checkpoints", [_initial_state()])
    # The last checkpoint belongs to the current stage; dropping it makes
    # the state fall back to the previous successful stage.
    if len(checkpoints) > 1:
        checkpoints.pop()
    target = checkpoints[-1]
    ctx["stage"] = target.get("stage", "received")
    ctx["policy"] = copy.deepcopy(target.get("policy"))
    ctx["input"] = copy.deepcopy(target.get("input"))
    ctx["decision"] = copy.deepcopy(target.get("decision"))
    ctx["checkpoint"] = copy.deepcopy(target)
    return ctx


def _canonical_condition(condition):
    """Stable text form of one condition, independent of key order."""
    return json.dumps(
        condition, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def _fingerprint(policy, decision):
    # Rules are folded in by rule name so writing order cannot affect the
    # fingerprint; conditions are canonicalized and sorted so neither their
    # sequence nor their key order affects it either.
    ordered_rules = sorted(
        policy.get("rules") or [], key=lambda rule: rule.get("rule", "")
    )
    payload = {
        "apiVersion": policy.get("apiVersion"),
        "package": policy.get("package"),
        "rules": [
            {
                "rule": rule["rule"],
                "effect": rule["effect"],
                "priority": rule["priority"],
                "when": sorted(
                    (
                        {key: condition[key] for key in sorted(condition)}
                        for condition in rule["when"]
                    ),
                    key=_canonical_condition,
                ),
            }
            for rule in ordered_rules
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
