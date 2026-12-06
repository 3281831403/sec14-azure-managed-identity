"""Azure managed identity IMDS: request validation, RBAC and token issue."""

from __future__ import annotations

import base64
import hashlib
import json
import re

ERROR = "invalid managed identity"
STAGES = ("parse", "validate", "authorize", "issue", "audit")
SELECTORS = ("client_id", "object_id", "msi_res_id")
API_VERSIONS = ("2018-02-01", "2019-08-01")
ROLES = ("Reader", "Contributor", "Owner", "Storage Blob Data Reader")
MAX_ASSIGNMENTS = 8
MAX_AUDIENCES = 4
MIN_TTL = 60
MAX_TTL = 86400
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}[a-z0-9]$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii() or not 1 <= len(value) <= limit:
        _fail()
    return value


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        _fail()
    return value


def _uuid(value):
    if not isinstance(value, str) or UUID.match(value) is None:
        _fail()
    return value


def _resource(value):
    text = _text(value, 200)
    if not text.startswith("https://") or "?" in text or "#" in text or "//" in text[8:]:
        _fail()
    if not text.endswith("/"):
        text += "/"
    return text


def _scope(value):
    text = _text(value, 200)
    if text == "*":
        return text
    return _resource(text)


def profile():
    """Report identity vocabulary and request budgets."""
    return {
        "stages": list(STAGES),
        "selectors": list(SELECTORS),
        "api_versions": list(API_VERSIONS),
        "roles": list(ROLES),
        "max_assignments": MAX_ASSIGNMENTS,
        "ttl": [MIN_TTL, MAX_TTL],
    }


def compile_identity(document):
    """Validate one managed identity and its role assignments."""
    if not isinstance(document, dict) or set(document) != {"identity"}:
        _fail()
    raw = _mapping(document["identity"], ("name", "tenant_id", "principal_id", "client_id", "ttl", "assignments"))
    name = _text(raw["name"], 32)
    if NAME.match(name) is None:
        _fail()
    assignments = []
    for item in _items(raw["assignments"], 1, MAX_ASSIGNMENTS):
        _mapping(item, ("scope", "role"))
        if item["role"] not in ROLES:
            _fail()
        assignments.append({"scope": _scope(item["scope"]), "role": item["role"]})
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "name": name,
        "tenant_id": _uuid(raw["tenant_id"]),
        "principal_id": _uuid(raw["principal_id"]),
        "client_id": _uuid(raw["client_id"]),
        "ttl": _int(raw["ttl"], MIN_TTL, MAX_TTL),
        "assignments": assignments,
    }


def validate_request(identity, request):
    """Validate IMDS headers, API version, identity selector and resource."""
    if identity.get("state") != "parsed":
        return identity
    raw = _mapping(request, ("resource", "api_version", "metadata", "selector", "now"))
    if raw["metadata"] != "true":
        _fail()
    if raw["api_version"] not in API_VERSIONS:
        _fail()
    selector = raw["selector"]
    if selector is None:
        selected = "default"
    else:
        if not isinstance(selector, dict) or len(selector) != 1:
            _fail()
        key = next(iter(selector))
        if key not in SELECTORS:
            _fail()
        _uuid(selector[key])
        expected = {"client_id": identity["client_id"], "object_id": identity["principal_id"], "msi_res_id": identity["principal_id"]}[key]
        if selector[key] != expected:
            _fail()
        selected = key
    resource = _resource(raw["resource"])
    now = _int(raw["now"], 0, 10 ** 9)
    return {
        "state": "validated",
        "stage": "validate",
        "stages": list(STAGES[:2]),
        "name": identity["name"],
        "tenant_id": identity["tenant_id"],
        "principal_id": identity["principal_id"],
        "client_id": identity["client_id"],
        "ttl": identity["ttl"],
        "assignments": identity["assignments"],
        "selector": selected,
        "resource": resource,
        "now": now,
    }


def _covers(scope, resource):
    if scope == "*":
        return True
    return resource.startswith(scope)


def authorize_assignment(validated):
    """Find the most specific assignment that covers the resource."""
    if validated.get("state") != "validated":
        return validated
    best = None
    for assignment in validated["assignments"]:
        if not _covers(assignment["scope"], validated["resource"]):
            continue
        if best is None or len(assignment["scope"]) > len(best["scope"]):
            best = assignment
    if best is None:
        _fail()
    state = dict(validated)
    state["state"] = "authorized"
    state["stage"] = "authorize"
    state["stages"] = list(STAGES[:3])
    state["assignment"] = dict(best)
    return state


def _b64(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def issue_token(authorized):
    """Issue a deterministic access token with the managed identity claims."""
    if authorized.get("state") != "authorized":
        return authorized
    issued_at = authorized["now"]
    expires_at = issued_at + authorized["ttl"]
    claims = {
        "aud": authorized["resource"],
        "iss": "https://imds.azure.local/",
        "iat": issued_at,
        "nbf": issued_at,
        "exp": expires_at,
        "tid": authorized["tenant_id"],
        "oid": authorized["principal_id"],
        "sub": authorized["principal_id"],
        "xms_mirid": f"/subscriptions/00000000-0000-0000-0000-000000000000/resourcegroups/{authorized['name']}",
    }
    header = _b64(b'{"alg":"none","typ":"JWT"}')
    payload = _b64(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signature = hashlib.sha256(f"{header}.{payload}".encode("ascii")).hexdigest()
    state = dict(authorized)
    state["state"] = "issued"
    state["stage"] = "issue"
    state["stages"] = list(STAGES[:4])
    state["access_token"] = f"{header}.{payload}.{signature}"
    state["claims"] = claims
    state["expires_at"] = expires_at
    return state


def _audit(issued):
    entries = [
        {
            "principal": issued["principal_id"],
            "resource": issued["resource"],
            "role": issued["assignment"]["role"],
            "status": 200,
        }
    ]
    state = dict(issued)
    state["state"] = "completed"
    state["stage"] = "audit"
    state["stages"] = list(STAGES)
    state["status"] = 200
    state["audit"] = entries
    return state


def _rejected(stage, reason, status, principal="", resource=""):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "error": reason,
        "status": status,
        "audit": [{"principal": principal, "resource": resource, "role": "", "status": status}],
    }


def run_imds(document, request):
    """Drive parse, validate, authorize, issue and audit for one token request."""
    try:
        identity = compile_identity(document)
    except ValueError:
        return _rejected("parse", "malformed_identity", 500)
    principal = identity["principal_id"]
    try:
        validated = validate_request(identity, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("validate", "malformed_request", 400, principal)
    try:
        authorized = authorize_assignment(validated)
    except ValueError:
        return _rejected("authorize", "no_assignment", 303, principal, validated["resource"])
    issued = issue_token(authorized)
    return _audit(issued)