from collections.abc import Awaitable
from copy import deepcopy
from decimal import Decimal
from typing import Any, cast
from unittest.mock import patch
from uuid import UUID

import aiohttp
import pytest
from aiohttp import web
from pydantic import ValidationError
from pytest_aiohttp import AiohttpServer
from yarl import URL

from neuro_admin_client import (
    AdminClient,
    AdminClientDummy,
    ProfileDefinition,
    SKUSelector,
)


PROFILE_ID = UUID("bb850b7a-5a39-4a06-bc72-91e415187b2f")
DEFINITION: dict[str, Any] = {
    "name": "dev-cpu",
    "cluster_name": "dev",
    "quotas": [
        {
            "name": "cpu",
            "selectors": [{"service": "compute", "metric": "cpu"}],
            "expected_unit": "count",
            "limit": "4.0000000000000000001",
            "mode": "hard",
        }
    ],
}
PROFILE: dict[str, Any] = {
    **DEFINITION,
    "id": str(PROFILE_ID),
    "version": 1,
    "status": "draft",
    "created_at": "2026-12-01T00:00:00Z",
    "updated_at": "2026-12-01T00:00:00Z",
    "confirmed_at": None,
    "source_id": None,
    "preview": [
        {
            "quota": "cpu",
            "sku_ids": [],
            "empty_selector_indexes": [0],
            "incompatible_sku_ids": [],
        }
    ],
}


@pytest.mark.parametrize("use_response", [False, True])
@pytest.mark.parametrize("extra_fields", [False, True])
async def test_profile_http_contract(
    aiohttp_server: AiohttpServer, use_response: bool, extra_fields: bool
) -> None:
    requests: list[tuple[str, str, object]] = []
    profile_payload = deepcopy(PROFILE)
    if extra_fields:
        profile_payload["future"] = True
        profile_payload["quotas"][0]["future"] = True
        profile_payload["quotas"][0]["selectors"][0]["future"] = True
        profile_payload["preview"][0]["future"] = True
    snapshot = {
        key: value for key, value in profile_payload.items() if key != "preview"
    }
    audit = {
        "id": 1,
        "profile_id": str(PROFILE_ID),
        "actor": "admin",
        "action": "create",
        "recorded_at": "2026-12-01T00:00:00Z",
        "before": None,
        "after": snapshot,
    }

    if extra_fields:
        audit["future"] = True

    async def handler(request: web.Request) -> web.Response:
        assert request.headers["Authorization"] == "Bearer test-token"
        body = await request.json() if request.can_read_body else None
        requests.append((request.method, request.path, body))
        if request.method == "DELETE":
            return web.Response(status=204)
        if request.path.endswith("/audit"):
            return web.json_response([audit])
        if request.method == "GET" and request.path.endswith("/quota_profiles"):
            return web.json_response([profile_payload])
        return web.json_response(
            profile_payload, status=201 if request.method == "POST" else 200
        )

    app = web.Application()
    app.router.add_route("*", "/apis/admin/v1/{path:.*}", handler)
    server = await aiohttp_server(app)
    definition = ProfileDefinition.model_validate(DEFINITION)
    async with AdminClient(
        base_url=server.make_url("/apis/admin/v1"), service_token="test-token"
    ) as client:
        profiles = await client.list_quota_profiles()
        assert profiles[0].quotas[0].limit == Decimal("4.0000000000000000001")
        assert profiles[0].preview[0].empty_selector_indexes == (0,)
        profile = await client.get_quota_profile(PROFILE_ID)
        assert profile.id == PROFILE_ID
        request_definition = profile if use_response else definition
        assert (
            await client.create_quota_profile(request_definition)
        ).as_definition() == definition
        await client.update_quota_profile(PROFILE_ID, request_definition)
        await client.duplicate_quota_profile(PROFILE_ID)
        await client.duplicate_quota_profile(PROFILE_ID, name="copy")
        await client.confirm_quota_profile(PROFILE_ID)
        await client.delete_quota_profile(PROFILE_ID)
        history = await client.get_quota_profile_audit(PROFILE_ID)
        assert history[0].before is None
        assert history[0].after is not None
        assert history[0].after.as_definition() == definition
    base = "/apis/admin/v1/quota_profiles"
    path = f"{base}/{PROFILE_ID}"
    assert requests == [
        ("GET", base, None),
        ("GET", path, None),
        ("POST", base, DEFINITION),
        ("PUT", path, DEFINITION),
        ("POST", path + "/duplicate", {}),
        ("POST", path + "/duplicate", {"name": "copy"}),
        ("POST", path + "/confirm", None),
        ("DELETE", path, None),
        ("GET", path + "/audit", None),
    ]


@pytest.mark.parametrize("status", [400, 401, 403, 404])
async def test_profile_errors(aiohttp_server: AiohttpServer, status: int) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.json_response({"error": "profile operation denied"}, status=status)

    app = web.Application()
    app.router.add_post("/quota_profiles/{id}/confirm", handler)
    server = await aiohttp_server(app)
    async with AdminClient(base_url=server.make_url("/")) as client:
        with pytest.raises(
            aiohttp.ClientResponseError, match="profile operation denied"
        ) as error:
            await client.confirm_quota_profile(PROFILE_ID)
        assert error.value.status == status


@pytest.mark.parametrize("limit", [4, 4.5, True, "-1", "NaN", "Infinity"])
def test_invalid_limits(limit: object) -> None:
    payload = {**DEFINITION, "quotas": [{**DEFINITION["quotas"][0], "limit": limit}]}
    with pytest.raises(ValidationError):
        ProfileDefinition.model_validate(payload)


async def test_dummy_quota_profiles_without_an_api() -> None:
    async with AdminClient(base_url=None) as client:
        assert isinstance(client, AdminClientDummy)
        profiles = await client.list_quota_profiles()
        profile = profiles.pop()
        definition = profile.as_definition()
        assert await client.list_quota_profiles() == [profile]
        assert await client.get_quota_profile(profile.id) == profile
        assert await client.create_quota_profile(definition) == profile
        assert await client.update_quota_profile(profile.id, definition) == profile
        assert await client.duplicate_quota_profile(profile.id) == profile
        assert await client.confirm_quota_profile(profile.id) == profile
        await client.delete_quota_profile(profile.id)
        history = await client.get_quota_profile_audit(profile.id)
        assert history[0].after is not None
        assert history[0].after.as_definition() == definition
        # Returned fixtures can be serialized like real API responses.
        assert history[0].model_dump(mode="json")["after"]["quotas"][0]["limit"] == "4"


@pytest.mark.parametrize(
    "anchor", [0, "1796083200", "2026-12-01T00:00:00", "2026-12-01T00:00:00+02:00"]
)
def test_invalid_fixed_anchor(anchor: object) -> None:
    payload = {
        **DEFINITION,
        "quotas": [
            {
                **DEFINITION["quotas"][0],
                "window": {
                    "kind": "fixed",
                    "duration_seconds": 86400,
                    "anchor": anchor,
                },
            }
        ],
    }
    with pytest.raises(ValidationError):
        ProfileDefinition.model_validate(payload)


@pytest.mark.parametrize(
    "window",
    [
        {"kind": "rolling", "duration_seconds": 3600},
        {
            "kind": "fixed",
            "duration_seconds": 86400,
            "anchor": "2026-12-01T00:00:00+00:00",
        },
    ],
)
def test_window_serialization(window: dict[str, object]) -> None:
    payload = {**DEFINITION, "quotas": [{**DEFINITION["quotas"][0], "window": window}]}
    definition = ProfileDefinition.model_validate(payload)
    assert definition.model_dump(mode="json", exclude_none=True) == payload


@pytest.mark.parametrize(
    "operation", ["get", "update", "delete", "duplicate", "confirm", "audit"]
)
@pytest.mark.parametrize(
    "profile_id",
    ["../clusters/prod", "../../..", "id?query", "id#fragment", "not-a-uuid"],
)
async def test_invalid_profile_id_never_sends_request(
    operation: str, profile_id: str
) -> None:
    # Deliberately bypass static typing to exercise inputs from untyped callers.
    invalid_id = cast(UUID, profile_id)
    async with AdminClient(base_url=URL("https://admin.example")) as client:
        call: Awaitable[object]
        if operation == "get":
            call = client.get_quota_profile(invalid_id)
        elif operation == "update":
            call = client.update_quota_profile(
                invalid_id, ProfileDefinition.model_validate(DEFINITION)
            )
        elif operation == "delete":
            call = client.delete_quota_profile(invalid_id)
        elif operation == "duplicate":
            call = client.duplicate_quota_profile(invalid_id)
        elif operation == "confirm":
            call = client.confirm_quota_profile(invalid_id)
        else:
            call = client.get_quota_profile_audit(invalid_id)
        with (
            patch.object(client, "_request") as request,
            pytest.raises(ValueError, match="UUID"),
        ):
            await call
        request.assert_not_called()


@pytest.mark.parametrize("level", ["profile", "quota", "selector", "window"])
def test_profile_request_rejects_unknown_fields(level: str) -> None:
    payload = deepcopy(DEFINITION)
    quota = payload["quotas"][0]
    quota["window"] = {"kind": "rolling", "duration_seconds": 3600}
    targets = {
        "profile": payload,
        "quota": quota,
        "selector": quota["selectors"][0],
        "window": quota["window"],
    }
    targets[level]["future"] = True
    with pytest.raises(ValidationError):
        ProfileDefinition.model_validate(payload)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("cluster_name", "dev"),
        ("service", "compute"),
        ("tier", "default"),
        ("metric", "cpu"),
        ("internal_metric", "millicpu"),
    ],
)
def test_selector_exact_and_template_fields_are_exclusive(
    field: str, value: str
) -> None:
    assert SKUSelector.model_validate({field: value}).model_dump(exclude_none=True) == {
        field: value
    }
    with pytest.raises(ValidationError, match="cannot contain template fields"):
        SKUSelector.model_validate({field: value, "sku_id": str(PROFILE_ID)})


def test_selector_requires_exact_id_or_template() -> None:
    assert SKUSelector(sku_id=PROFILE_ID).sku_id == PROFILE_ID
    with pytest.raises(ValidationError, match="at least one field"):
        SKUSelector()


@pytest.mark.parametrize(
    "field",
    [
        "sku_id",
        "cluster_name",
        "service",
        "tier",
        "metric",
        "internal_metric",
    ],
)
@pytest.mark.parametrize("value", [None, "", " ", 1, False, [], {}, "x" * 257])
def test_selector_rejects_invalid_supplied_fields(field: str, value: object) -> None:
    selector = {"service": "compute", "metric": "cpu", field: value}
    payload = {
        **DEFINITION,
        "quotas": [{**DEFINITION["quotas"][0], "selectors": [selector]}],
    }
    with pytest.raises(ValidationError):
        ProfileDefinition.model_validate(payload)


@pytest.mark.parametrize(
    ("cluster", "selector", "valid"),
    [
        (None, {"metric": "cpu"}, True),
        ("dev", {"metric": "cpu"}, True),
        ("dev", {"metric": "cpu", "tier": "default"}, True),
        ("dev", {"metric": "cpu", "cluster_name": "dev"}, True),
        ("dev", {"sku_id": "00000000-0000-0000-0000-000000000001"}, True),
        (None, {"sku_id": "00000000-0000-0000-0000-000000000001"}, False),
        (None, {"metric": "cpu", "cluster_name": "dev"}, False),
        ("dev", {"metric": "cpu", "cluster_name": "other"}, False),
        (
            "dev",
            {"sku_id": "00000000-0000-0000-0000-000000000001", "metric": "cpu"},
            False,
        ),
        ("dev", {"metric": "cpu", "unknown": "value"}, False),
        ("dev", {"service": "unknown"}, False),
        ("dev", {}, False),
    ],
)
def test_selector_scope_and_round_trip(
    cluster: str | None,
    selector: dict[str, str],
    valid: bool,
) -> None:
    payload = {
        **DEFINITION,
        "quotas": [{**DEFINITION["quotas"][0], "selectors": [selector]}],
    }
    payload["cluster_name"] = cluster
    if not valid:
        with pytest.raises(ValidationError):
            ProfileDefinition.model_validate(payload)
        return
    profile = ProfileDefinition.model_validate(payload)
    serialized = profile.model_dump(mode="json", exclude_none=True)
    assert serialized["quotas"][0]["selectors"] == [selector]
    assert ProfileDefinition.model_validate(serialized) == profile


def test_selector_preserves_python_uuid() -> None:
    selector = SKUSelector(sku_id=PROFILE_ID)
    assert selector.sku_id == PROFILE_ID
    assert selector.model_dump(mode="json") == {"sku_id": str(PROFILE_ID)}
    assert SKUSelector.model_validate_json(selector.model_dump_json()) == selector


def test_quota_names_must_be_unique() -> None:
    with pytest.raises(ValidationError, match="Quota names must be unique"):
        ProfileDefinition.model_validate(
            {**DEFINITION, "quotas": DEFINITION["quotas"] * 2}
        )
