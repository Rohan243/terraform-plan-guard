#!/usr/bin/env python3
"""Five must-fix questions for a Terraform plan. One "yes" blocks the change.

    terraform plan -out=plan.bin
    terraform show -json plan.bin > plan.json
    python3 plan_guard.py plan.json

Exit code 0: approved. Exit code 1: something must be fixed first, or the file
can't be read. Needs Python 3.10 or newer and no other packages.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
from typing import Iterator, NamedTuple

QUESTIONS = (
    "Is a port open to the whole internet?",
    "Can strangers read private files?",
    "Does a role have full admin rights?",
    "Can a role hand out new permissions without a limit?",
    "Can a stranger assume a role?",
)

# These calls write permissions. They are fine only together with a limit.
WRITES_PERMISSIONS = (
    "iam:PutRolePolicy",
    "iam:AttachRolePolicy",
    "iam:PutUserPolicy",
    "iam:AttachUserPolicy",
    "iam:CreatePolicyVersion",
    "iam:SetDefaultPolicyVersion",
    "iam:PutRolePermissionsBoundary",
    "iam:DeleteRolePermissionsBoundary",
    "iam:DeleteUserPermissionsBoundary",
)

# These calls take over an identity. They are fine for one name, not for all.
TAKES_OVER_IDENTITY = (
    "iam:UpdateAssumeRolePolicy",
    "iam:PassRole",
    "iam:CreateAccessKey",
    "iam:CreateLoginProfile",
    "iam:UpdateLoginProfile",
    "iam:AddUserToGroup",
    "iam:PutGroupPolicy",
    "iam:AttachGroupPolicy",
)

ADMIN_POLICIES = ("AdministratorAccess", "PowerUserAccess", "IAMFullAccess")

# Condition keys that really narrow down who is calling.
CALLER_LIMITS = (
    "aws:sourcearn",
    "aws:sourceaccount",
    "aws:principalorgid",
    "aws:principalarn",
    "aws:principalaccount",
    "aws:sourcevpc",
    "aws:sourcevpce",
    "aws:sourceip",
    "aws:userid",
)
EXACT_TESTS = ("stringequals", "stringlike", "arnequals", "arnlike", "ipaddress")

GITHUB = "token.actions.githubusercontent.com"
UNKNOWN = "(only known after apply)"
POLICY_FIELDS = ("policy", "assume_role_policy")


class Rule(NamedTuple):
    """One statement of one policy, and the resource it belongs to."""

    address: str
    kind: str
    statement: dict
    unreadable: str = ""  # the field that Terraform only knows after the apply


def as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def matches(patterns, word: str) -> bool:
    """IAM actions ignore upper and lower case and may contain * and ?."""
    return any(fnmatch.fnmatchcase(word.lower(), str(p).lower()) for p in as_list(patterns))


# ---------------------------------------------------------------- reading the plan


def resources(plan: dict) -> Iterator[tuple[str, str, dict, dict]]:
    """(address, type, values, values not known yet) from a plan or from a state."""
    if "resource_changes" in plan:
        for item in plan["resource_changes"]:
            change = item["change"]
            if change.get("after") is not None and change["actions"] != ["delete"]:
                yield item["address"], item["type"], change["after"], change.get("after_unknown") or {}
        return
    modules = [(plan.get("values") or {}).get("root_module") or {}]
    while modules:
        module = modules.pop()
        modules += module.get("child_modules", [])
        for item in module.get("resources", []):
            if item.get("mode", "managed") == "managed":
                yield item["address"], item["type"], item["values"], {}


def policy_references(plan: dict) -> dict[tuple[str, str], str]:
    """Which other blocks a policy is made from. Only a plan knows this, a state doesn't."""
    found = {}
    modules = [("", (plan.get("configuration") or {}).get("root_module") or {})]
    while modules:
        prefix, module = modules.pop()
        for name, call in (module.get("module_calls") or {}).items():
            modules.append((f"{prefix}module.{name}.", call.get("module") or {}))
        for item in module.get("resources") or []:
            for field in POLICY_FIELDS:
                expression = (item.get("expressions") or {}).get(field) or {}
                found[prefix + item["address"], field] = " ".join(expression.get("references") or [])
    return found


def document_statement(block: dict) -> dict:
    """A statement block of aws_iam_policy_document, in the shape of a JSON policy."""
    principals: dict[str, list] = {}
    for principal in block.get("principals") or []:
        names = principal.get("identifiers") or [UNKNOWN]
        principals.setdefault(principal.get("type") or "AWS", []).extend(names)
    conditions: dict[str, dict] = {}
    for condition in block.get("condition") or []:
        values = [value or UNKNOWN for value in condition.get("values") or [UNKNOWN]]
        conditions.setdefault(condition["test"], {})[condition["variable"]] = values
    statement = {
        "Effect": block.get("effect") or "Allow",
        "Action": block.get("actions"),
        "NotAction": block.get("not_actions"),
        "Resource": [name or UNKNOWN for name in as_list(block.get("resources"))] or [UNKNOWN],
        "NotResource": block.get("not_resources"),
        "Condition": conditions,
    }
    if principals:
        statement["Principal"] = "*" if "*" in principals else principals
    return statement


def rules(plan: dict) -> Iterator[Rule]:
    """Every statement of every policy in the plan."""
    references = policy_references(plan)
    for address, kind, values, unknown in resources(plan):
        if kind == "aws_iam_policy_document":  # finished during the apply, so read its parts
            for block in values.get("statement") or []:
                yield Rule(address, kind, document_statement(block))
        if kind == "aws_s3_bucket":
            continue
        for field in POLICY_FIELDS:
            if unknown.get(field) is True:
                source = references.get((re.sub(r"\[[^\]]*\]", "", address), field), "")
                if "data.aws_iam_policy_document." not in source:
                    yield Rule(address, kind, {}, unreadable=field)
            text = values.get(field)
            if isinstance(text, str) and text.strip().startswith("{"):
                for statement in as_list(json.loads(text).get("Statement")):
                    yield Rule(address, kind, statement)


# ---------------------------------------------------------------- reading one statement


def conditions(statement: dict) -> Iterator[tuple[str, str, list]]:
    """(test, key, values) for every condition of a statement."""
    for test, pairs in (statement.get("Condition") or {}).items():
        for key, values in pairs.items():
            yield test.lower(), key.lower(), as_list(values)


def is_limited(statement: dict, keys: tuple[str, ...]) -> bool:
    """Does one of these condition keys really limit the statement?"""
    return any(
        key.startswith(keys)
        and test.startswith(EXACT_TESTS)
        and not test.endswith("ifexists")
        and "*" not in values
        and "0.0.0.0/0" not in values
        for test, key, values in conditions(statement)
    )


def is_for_everybody(statement: dict) -> bool:
    principal = statement.get("Principal")
    return principal == "*" or (isinstance(principal, dict) and "*" in as_list(principal.get("AWS")))


def lets_somebody_in(statement: dict) -> bool:
    """Is this a trust policy, so does it decide who may use a role?"""
    actions = [str(action) for action in as_list(statement.get("Action"))]
    return any(a.lower().startswith("sts:assumerole") or a in ("*", "sts:*") for a in actions)


# ---------------------------------------------------------------- the five questions


def open_port_reasons(address: str, kind: str, values: dict, allowed_ports) -> list[str]:
    if kind == "aws_vpc_security_group_ingress_rule":
        openings = [values]
    elif kind == "aws_security_group_rule" and values.get("type") == "ingress":
        openings = [values]
    elif kind in ("aws_security_group", "aws_default_security_group"):
        openings = values.get("ingress") or []
    else:
        openings = []
    reasons = []
    for opening in openings:
        networks = []
        for field in ("cidr_ipv4", "cidr_blocks", "cidr_ipv6", "ipv6_cidr_blocks"):
            networks += as_list(opening.get(field))
        wide = [network for network in networks if network and int(network.split("/")[-1]) < 8]
        first, last = opening.get("from_port"), opening.get("to_port")
        if not wide or (first == last and first in allowed_ports):
            continue
        protocol = str(opening.get("ip_protocol") or opening.get("protocol"))
        port = "everything" if first in (None, -1) or protocol == "-1" else f"port {first}"
        reasons.append(f"{address} opens {port} to {wide[0]}")
    return reasons


def stranger_reasons(rule: Rule) -> list[str]:
    """A trust policy: who may use this role?"""
    reasons = []
    statement = rule.statement
    if is_for_everybody(statement) and not is_limited(statement, CALLER_LIMITS):
        reasons.append(f"{rule.address} may be used by anybody")
    keys = [key for _, key, _ in conditions(statement)]
    if GITHUB in json.dumps(statement["Principal"]) or any(GITHUB in key for key in keys):
        subjects = [v for _, key, values in conditions(statement) if key == f"{GITHUB}:sub" for v in values]
        named = all(s == UNKNOWN or re.match(r"repo:[^*?/]+/", s) for s in subjects)
        if not subjects or not named:
            reasons.append(f"{rule.address} may be used by any project on GitHub")
    return reasons


def public_file_reasons(rule: Rule, public_paths) -> list[str]:
    """A resource policy for everybody: is it only about files that are meant to be public?"""
    if not is_for_everybody(rule.statement) or is_limited(rule.statement, CALLER_LIMITS):
        return []
    for resource in as_list(rule.statement.get("Resource")):
        name = resource.split(":::")[-1]
        path = name.partition("/")[2]
        if not any(path.startswith(public.rstrip("*")) for public in public_paths):
            return [f"{rule.address} lets everybody use {name}"]
    return []


def is_admin(statement: dict) -> bool:
    actions = [str(action) for action in as_list(statement.get("Action"))]
    everything = any(a == "*" or a.endswith(":*") for a in actions) or bool(statement.get("NotAction"))
    return "*" in as_list(statement.get("Resource")) and everything


def new_permission_reasons(rule: Rule, bounded_roles: set, boundary_denies: list[dict]) -> list[str]:
    statement = rule.statement
    actions = as_list(statement.get("Action"))
    targets = [str(target) for target in as_list(statement.get("Resource"))]

    writes = [action for action in WRITES_PERMISSIONS if matches(actions, action)]
    limit = is_limited(statement, ("iam:permissionsboundary",)) or any(
        all(matches(deny.get("Action"), action) for action in writes) for deny in boundary_denies
    )
    if targets and all(target.split(":role/")[-1] in bounded_roles for target in targets):
        # these roles carry a permissions boundary already
        writes = [a for a in writes if a not in ("iam:PutRolePolicy", "iam:AttachRolePolicy")]
    only_attach = set(writes) <= {"iam:AttachRolePolicy", "iam:AttachUserPolicy"}
    if writes and only_attach and is_limited(statement, ("iam:policyarn",)):
        writes = []
    if writes and not limit:
        verb = "remove or change the limit on" if "Boundary" in writes[0] else "write any permission on"
        if targets == ["*"] or not targets:
            target = "every role"
        else:
            target = targets[0].split(":")[-1].replace("*", "every role", 1)
        return [f"{rule.address} may {verb} {target} ({writes[0]}, no limit)"]

    open_targets = [
        target
        for target in targets
        if target.endswith("*") and not re.search(r":(role|user)/[^*]+", target)
    ]
    takeover = [action for action in TAKES_OVER_IDENTITY if matches(actions, action)]
    if takeover and open_targets:
        return [f"{rule.address} may take over any identity ({takeover[0]} on everything)"]
    return []


def ask(plan: dict, allowed_ports=(80, 443), public_paths=()) -> list[list[str]]:
    """Five lists of reasons, one for each question. An empty list means "no"."""
    ports, files, admin, permissions, strangers = answers = [[] for _ in QUESTIONS]

    bounded_roles = set()
    for address, kind, values, unknown in resources(plan):
        ports += open_port_reasons(address, kind, values, allowed_ports)
        if kind == "aws_s3_bucket_acl" and str(values.get("acl")).startswith("public"):
            files.append(f"{address} lets everybody read the whole bucket")
        for arn in as_list(values.get("policy_arn")) + as_list(values.get("managed_policy_arns")):
            name = str(arn).split("/")[-1]
            if name in ADMIN_POLICIES:
                admin.append(f"{address} attaches {name}")
        if kind == "aws_iam_role":
            if values.get("permissions_boundary") or unknown.get("permissions_boundary"):
                bounded_roles.add(values.get("name"))

    every_rule = list(rules(plan))
    boundary_denies = [
        rule.statement
        for rule in every_rule
        if rule.statement.get("Effect") == "Deny"
        and any("permissionsboundary" in key for _, key, _ in conditions(rule.statement))
    ]
    for rule in every_rule:
        if rule.unreadable:  # not knowing is not a "no"
            if rule.unreadable == "assume_role_policy":
                answer = strangers
            else:
                answer = permissions if rule.kind.startswith("aws_iam") else files
            answer.append(f"{rule.address} can't be read before the apply. A person has to look at it")
        elif rule.statement.get("Effect") != "Allow":
            continue
        elif rule.statement.get("Principal"):
            if lets_somebody_in(rule.statement):
                strangers += stranger_reasons(rule)
            else:
                files += public_file_reasons(rule, public_paths)
        elif is_admin(rule.statement):
            what = ", ".join(as_list(rule.statement.get("Action"))) or "nearly everything"
            admin.append(f"{rule.address} may do {what} everywhere")
        else:
            permissions += new_permission_reasons(rule, bounded_roles, boundary_denies)
    return [sorted(set(reasons)) for reasons in answers]


# ---------------------------------------------------------------- the report


def report(answers: list[list[str]], color: bool) -> str:
    red, green, bold, end = ("\033[31m", "\033[32m", "\033[1m", "\033[0m") if color else ("",) * 4
    width = max(map(len, QUESTIONS))
    lines = []
    for number, (question, reasons) in enumerate(zip(QUESTIONS, answers), 1):
        verdict = f"{red}YES{end}" if reasons else f"{green}no{end}"
        lines.append(f"{number}. {question:<{width}}  {verdict}")
        lines += [f"     {reason}" for reason in reasons]
    count = sum(map(bool, answers))
    if count:
        lines.append(f"\n{red}{bold}NOT approved.{end} {count} of {len(QUESTIONS)} must be fixed first.")
    else:
        lines.append(f"\n{green}{bold}Approved.{end} Nothing on the must-fix list.")
    return "\n".join(lines)


def load(path: str) -> dict:
    """Reads the file. An empty plan proves nothing, so it is an error too."""
    with open(path, encoding="utf-8") as file:
        plan = json.load(file)
    if not isinstance(plan, dict) or not list(resources(plan)):
        raise ValueError("there are no resources in this file")
    return plan


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Five must-fix questions for a Terraform plan.")
    parser.add_argument("plan", help="the output of: terraform show -json plan.bin")
    parser.add_argument(
        "--open-port", type=int, action="append", metavar="PORT",
        help="a port that may be open to the internet (default: 80 and 443)",
    )
    parser.add_argument(
        "--public-path", action="append", default=[], metavar="PATH",
        help="files that strangers may read, for example 'website/*' (default: none)",
    )
    options = parser.parse_args(arguments)
    try:
        answers = ask(load(options.plan), options.open_port or (80, 443), options.public_path)
    except (OSError, ValueError, KeyError, AttributeError, TypeError) as error:
        print(f"NOT approved. I can't read this plan: {error}", file=sys.stderr)
        return 1
    print(report(answers, color=sys.stdout.isatty()))
    return 1 if any(answers) else 0


if __name__ == "__main__":
    sys.exit(main())
