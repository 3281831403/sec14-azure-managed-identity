"""Public acceptance tests for Azure managed identity token issue."""

from __future__ import annotations

import base64
import json

import pytest

from azuremi import (
    STAGES,
    authorize_assignment,
    compile_identity,
    issue_token,
    profile,
    run_imds,
    validate_request,
)

TENANT = "11111111-1111-1111-1111-111111111111"
PRINCIPAL = "22222222-2222-2222-2222-222222222222"
CLIENT = "33333333-3333-3333-3333-333333333333"
SCOPE = "https://storage.azure.com/"


def identity(assignments=None, ttl=3600, **over):
    raw = {
        "name": "web-prod",
        "tenant_id": TENANT,
        "principal_id": PRINCIPAL,
        "client_id": CLIENT,
        "ttl": ttl,
        "assignments": [{"scope": SCOPE, "role": "Reader"}] if assignments is None else assignments,
    }
    raw.update(over)
    return {"identity": raw}


def request(resource="https://storage.azure.com", selector=None, metadata="true", api_version="2018-02-01", now=1000):
    return {"resource": resource, "api_version": api_version, "metadata": metadata, "selector": selector, "now": now}


def validated(document=None, req=None):
    return validate_request(compile_identity(document or identity()), req or request())


def authorized(document=None, req=None):
    return authorize_assignment(validated(document, req))


def test_identity_shape_and_assignment_bounds():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["roles"] == ["Reader", "Contributor", "Owner", "Storage Blob Data Reader"]
    assert front["ttl"] == [60, 86400]
    parsed = compile_identity(identity())
    assert parsed["state"] == "parsed" and parsed["stages"] == ["parse"]

    with pytest.raises(ValueError):
        compile_identity(identity(tenant_id="AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA"))
    with pytest.raises(ValueError):
        compile_identity(identity(ttl=59))
    with pytest.raises(ValueError):
        compile_identity(identity(ttl=86401))
    with pytest.raises(ValueError):
        compile_identity(identity(assignments=[{"scope": SCOPE, "role": "Admin"}]))
    with pytest.raises(ValueError):
        compile_identity(identity(assignments=[{"scope": SCOPE, "role": "Reader"}] * 9))
    with pytest.raises(ValueError):
        compile_identity(identity(name="Web-Prod"))


def test_request_validation_normalizes_and_matches_selector():
    out = validated()
    assert out["state"] == "validated" and out["stages"] == ["parse", "validate"]
    assert out["resource"] == "https://storage.azure.com/"
    assert out["selector"] == "default"

    by_client = validated(req=request(selector={"client_id": CLIENT}))
    assert by_client["selector"] == "client_id"
    assert validated(req=request(selector={"object_id": PRINCIPAL}))["selector"] == "object_id"

    with pytest.raises(ValueError):
        validated(req=request(metadata="True"))
    with pytest.raises(ValueError):
        validated(req=request(api_version="2020-01-01"))
    with pytest.raises(ValueError):
        validated(req=request(selector={"client_id": PRINCIPAL}))
    with pytest.raises(ValueError):
        validated(req=request(selector={"client_id": CLIENT, "object_id": PRINCIPAL}))
    with pytest.raises(ValueError):
        validated(req=request(resource="http://storage.azure.com"))


def test_authorization_scope_precedence_and_root():
    out = authorized()
    assert out["state"] == "authorized" and out["assignment"]["role"] == "Reader"

    broad = identity(assignments=[{"scope": SCOPE, "role": "Reader"}, {"scope": "https://storage.azure.com/container/", "role": "Owner"}])
    specific = authorize_assignment(validated(broad, request(resource="https://storage.azure.com/container/blob")))
    assert specific["assignment"]["role"] == "Owner"

    root = identity(assignments=[{"scope": "*", "role": "Reader"}])
    assert authorize_assignment(validated(root, request(resource="https://vault.azure.net/")))["assignment"]["scope"] == "*"

    with pytest.raises(ValueError):
        authorized(identity(assignments=[{"scope": "https://vault.azure.net/", "role": "Reader"}]))


def test_token_claims_and_audit_status():
    issued = issue_token(authorized())
    assert issued["state"] == "issued" and issued["stages"] == list(STAGES[:4])
    header, payload, signature = issued["access_token"].split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    assert claims["aud"] == "https://storage.azure.com/"
    assert claims["iat"] == 1000 and claims["nbf"] == 1000 and claims["exp"] == 4600
    assert claims["tid"] == TENANT and claims["oid"] == PRINCIPAL
    assert len(signature) == 64
    assert issue_token(authorized()) == issued

    done = run_imds(identity(), request())
    assert done["state"] == "completed" and done["status"] == 200
    assert done["audit"] == [{"principal": PRINCIPAL, "resource": "https://storage.azure.com/", "role": "Reader", "status": 200}]


def test_pipeline_status_codes_and_rollback():
    ok = run_imds(identity(), request())
    assert ok["stages"] == list(STAGES) and ok["access_token"].startswith("e")

    missing = run_imds(identity(), request(metadata="false"))
    assert missing["state"] == "rejected" and missing["stage"] == "validate" and missing["status"] == 400
    assert missing["stages"] == ["parse", "validate"] and missing["audit"][0]["status"] == 400

    forbidden = run_imds(identity(assignments=[{"scope": "https://vault.azure.net/", "role": "Reader"}]), request())
    assert forbidden["stage"] == "authorize" and forbidden["status"] == 303
    assert forbidden["audit"][0]["status"] == 303

    malformed = run_imds({"identity": {}}, request())
    assert malformed["stage"] == "parse" and malformed["status"] == 500