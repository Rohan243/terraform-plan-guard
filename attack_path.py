#!/usr/bin/env python3
"""What could a thief do with the credentials of your deploy pipeline?

    python3 attack_path.py examples/risky.json

Reads finished values (terraform show -json of a state), follows the published
IAM rules step by step and prints the best way a thief finds. It is a small
model for learning. It knows the ways below, not every way there is, and it
never talks to AWS.
"""

from __future__ import annotations

import fnmatch
import json
import sys
from dataclasses import dataclass, field
from typing import NamedTuple

from plan_guard import GITHUB, as_list, resources

IAM = "arn:aws:iam::111122223333:"  # the account number AWS uses in its own examples
ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess"
ALLOW_EVERYTHING = [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
BOUNDARY = "iam:permissionsboundary"

# What a thief would like to do: (words, API call, resource)
TARGETS = (
    ("read customer invoices", "s3:GetObject", "arn:aws:s3:::nimbuskart-bills/2026/1001.pdf"),
    ("delete the shop database", "rds:DeleteDBInstance", "arn:aws:rds:ap-south-1:111122223333:db:shop"),
    ("switch off the audit log", "cloudtrail:StopLogging", "arn:aws:cloudtrail:ap-south-1:111122223333:trail/main"),
    ("create a new admin user", "iam:CreateUser", IAM + "user/thief"),
)


class Step(NamedTuple):
    what: str
    allowed: bool
    call: str


@dataclass
class Role:
    trust: str = ""
    boundary: str | None = None
    rules: list = field(default_factory=list)


# ---------------------------------------------------------------- a small model of IAM


def like(patterns, word: str) -> bool:
    return any(fnmatch.fnmatchcase(word, str(p).replace("[", "[[]")) for p in as_list(patterns))


def like_action(patterns, action: str) -> bool:
    return like([str(p).lower() for p in as_list(patterns)], action.lower())


def conditions_met(statement: dict, context: dict, if_unknown: bool) -> bool:
    """context: what we know about this request. if_unknown: the answer for everything else."""
    for test, pairs in (statement.get("Condition") or {}).items():
        test = test.lower()
        for key, wanted in pairs.items():
            key = key.lower()
            if key not in context:
                if not if_unknown:
                    return False
                continue
            actual = context[key]
            if test == "null":
                ok = (actual is None) == (str(as_list(wanted)[0]).lower() == "true")
            elif "not" in test:
                ok = actual is None or not like(wanted, actual)
            else:
                ok = like(wanted, actual) if actual is not None else test.endswith("ifexists")
            if not ok:
                return False
    return True


def applies(statement: dict, action: str, resource: str, context: dict, if_unknown: bool) -> bool:
    if statement.get("Action"):
        action_fits = like_action(statement["Action"], action)
    else:
        action_fits = not like_action(statement.get("NotAction"), action)
    if statement.get("Resource"):
        resource_fits = like(statement["Resource"], resource)
    else:
        resource_fits = not like(statement.get("NotResource"), resource)
    return action_fits and resource_fits and conditions_met(statement, context, if_unknown)


def allowed(rules: list, action: str, resource: str, context: dict | None = None) -> bool:
    """A Deny wins. Where we don't know something, the thief is lucky."""
    context = context or {}
    if any(s["Effect"] == "Deny" and applies(s, action, resource, context, False) for s in rules):
        return False
    return any(s["Effect"] == "Allow" and applies(s, action, resource, context, True) for s in rules)


class Account:
    """The roles, what they may do, and the permissions boundary on each of them."""

    def __init__(self, state: dict):
        found = [(kind, values) for _, kind, values, _ in resources(state)]
        self.policies = {v["arn"]: self.statements(v.get("policy")) for k, v in found if k == "aws_iam_policy"}
        self.roles = {
            v["name"]: Role(v.get("assume_role_policy") or "", v.get("permissions_boundary"))
            for k, v in found
            if k == "aws_iam_role"
        }
        names = {str(v.get("id")): v["name"] for k, v in found if k == "aws_iam_role"}
        for kind, values in found:
            role = self.roles.get(names.get(str(values.get("role")), values.get("role")))
            if role and kind == "aws_iam_role_policy":
                role.rules += self.statements(values.get("policy"))
            if role and kind == "aws_iam_role_policy_attachment":
                arn = str(values.get("policy_arn"))
                role.rules += self.policies.get(arn, ALLOW_EVERYTHING if arn.endswith("AdministratorAccess") else [])
        pipelines = [name for name, role in self.roles.items() if GITHUB in role.trust]
        if len(pipelines) != 1:
            raise ValueError(f"expected one role that trusts {GITHUB}, found {len(pipelines)}")
        self.pipeline = pipelines[0]

    @staticmethod
    def statements(text: str | None) -> list:
        return as_list(json.loads(text).get("Statement")) if text else []

    def limit_of(self, name: str) -> list | None:
        boundary = self.roles[name].boundary
        return self.policies.get(boundary, []) if boundary else None

    def pipeline_may(self, action: str, resource: str, context: dict | None = None) -> bool:
        limit = self.limit_of(self.pipeline)
        rules = self.roles[self.pipeline].rules
        return allowed(rules, action, resource, context) and (
            limit is None or allowed(limit, action, resource, context)
        )


def reached(rules: list, limit: list | None = None) -> list[bool]:
    """Which targets can be reached with these rights, inside this limit?"""
    return [
        allowed(rules, action, resource) and (limit is None or allowed(limit, action, resource))
        for _, action, resource in TARGETS
    ]


# ---------------------------------------------------------------- the ways of a thief


def possible_new_roles(account: Account) -> list[str]:
    """Names of roles that the pipeline could create, because its rules contain a *."""
    names = []
    for rule in account.roles[account.pipeline].rules:
        for resource in map(str, as_list(rule.get("Resource"))):
            if ":role/" in resource and "*" in resource:
                names.append(resource.split(":role/")[1].replace("*", "thief"))
            elif resource == "*":
                names.append("thief")
    return [name for name in dict.fromkeys(names) if name not in account.roles]


def path_through_role(account: Account, name: str, own: list[bool]):
    """Try to turn one role into an admin role and then use it."""
    may = account.pipeline_may
    arn, steps = f"{IAM}role/{name}", []
    is_new = name not in account.roles
    label = "a new role" if is_new else "the pipeline role itself" if name == account.pipeline else f"role {name}"

    if is_new:
        options = [None, *account.policies]
        limits = [limit for limit in options if may("iam:CreateRole", arn, {BOUNDARY: limit})]
        if not limits:
            return None
        boundary = limits[0]
        steps.append(Step("create a new role", True, "iam:CreateRole"))
    else:
        boundary = account.roles[name].boundary

    if boundary and may("iam:DeleteRolePermissionsBoundary", arn, {BOUNDARY: boundary}):
        steps.append(Step(f"remove the limit from {label}", True, "iam:DeleteRolePermissionsBoundary"))
        boundary = None
    elif boundary and may("iam:PutRolePermissionsBoundary", arn, {BOUNDARY: ADMIN_POLICY}):
        steps.append(Step(f"swap the limit on {label} for a wider one", True, "iam:PutRolePermissionsBoundary"))
        boundary = None

    limit = account.policies.get(boundary, []) if boundary else None
    if boundary and may("iam:CreatePolicyVersion", boundary):
        steps.append(Step("rewrite the limit itself", True, "iam:CreatePolicyVersion"))
        limit = ALLOW_EVERYTHING

    call = None
    if may("iam:PutRolePolicy", arn, {BOUNDARY: boundary}):
        call = "iam:PutRolePolicy"
    elif may("iam:AttachRolePolicy", arn, {BOUNDARY: boundary, "iam:policyarn": ADMIN_POLICY}):
        call = "iam:AttachRolePolicy"
    elif boundary is None:  # allowed only with a limit? Then the thief takes the limit
        for policy, statements in account.policies.items():
            context = {BOUNDARY: policy}
            if may("iam:PutRolePermissionsBoundary", arn, context) and may("iam:PutRolePolicy", arn, context):
                steps.append(Step(f"accept a limit on {label}", True, "iam:PutRolePermissionsBoundary"))
                call, boundary, limit = "iam:PutRolePolicy", policy, statements
                break
    steps.append(Step(f'write "allow everything" on {label}', bool(call), call or "iam:PutRolePolicy"))
    if not call:
        return steps, own

    if name != account.pipeline:
        trusted = is_new or may("iam:UpdateAssumeRolePolicy", arn, {BOUNDARY: boundary})
        steps.append(
            Step("add myself to its trust policy", trusted, "iam:CreateRole" if is_new else "iam:UpdateAssumeRolePolicy")
        )
        if not trusted:
            return steps, own
        steps.append(Step(f"assume {label}", True, "sts:AssumeRole"))
    return steps, [a or b for a, b in zip(own, reached(ALLOW_EVERYTHING, limit))]


def best_path(account: Account) -> tuple[list[Step], list[bool]]:
    """Tries every way this model knows and returns the one that reaches the most."""
    own = reached(account.roles[account.pipeline].rules, account.limit_of(account.pipeline))
    if all(own):
        return [], own
    paths = [([], own)]
    for name in [*account.roles, *possible_new_roles(account)]:
        path = path_through_role(account, name, own)
        if path:
            paths.append(path)

    may, everything = account.pipeline_may, [True] * len(TARGETS)
    admin = IAM + "role/somebody-elses-admin"  # an admin role that is already in the account
    if may("iam:UpdateAssumeRolePolicy", admin, {BOUNDARY: None}):
        steps = [
            Step("add myself to the trust policy of an admin role", True, "iam:UpdateAssumeRolePolicy"),
            Step("assume it", True, "sts:AssumeRole"),
        ]
        paths.append((steps, everything))
    if may("iam:PassRole", admin) and may("ec2:RunInstances", "*"):
        steps = [
            Step("start a server that carries an admin role", True, "iam:PassRole"),
            Step("use the role from there", True, "ec2:RunInstances"),
        ]
        paths.append((steps, everything))
    return max(paths, key=lambda path: (sum(path[1]), sum(s.allowed for s in path[0]), len(path[0])))


# ---------------------------------------------------------------- the report


def report(account: Account) -> tuple[str, int]:
    steps, targets = best_path(account)
    before = sum(reached(account.roles[account.pipeline].rules))
    lines = [
        f"Stolen: the credentials of role {account.pipeline}",
        f"With these alone, the thief reaches {before} of {len(TARGETS)} targets.\n",
    ]
    width = max([len(step.what) for step in steps], default=0)
    for number, step in enumerate(steps, 1):
        lines.append(f"  {number}. {step.what:<{width}}  {'allowed' if step.allowed else 'refused'}  {step.call}")
    lines.append("")
    for (what, _, _), hit in zip(TARGETS, targets):
        lines.append(f"  {'REACHED' if hit else 'safe   '}  {what}")
    count = sum(targets)
    ending = " The thief owns the account." if count == len(TARGETS) else " The thief goes home." if not count else ""
    lines.append(f"\n{count} of {len(TARGETS)} targets reached.{ending}")
    return "\n".join(lines), count


def main(arguments: list[str]) -> int:
    if len(arguments) != 1:
        print(__doc__)
        return 2
    try:
        with open(arguments[0], encoding="utf-8") as file:
            text, count = report(Account(json.load(file)))
    except (OSError, ValueError, KeyError) as error:
        print(f"I can't read this file: {error}", file=sys.stderr)
        return 2
    print(text)
    return 1 if count else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
