from datetime import datetime, timezone
from typing import Any
from uuid import UUID

import aiohttp
import pytest
from aiohttp import web
from pydantic import ValidationError
from pytest_aiohttp import AiohttpServer
from yarl import URL

from neuro_admin_client import (
    AdminClient,
    BackfillQuotaSchedulesRequest,
    ClusterQuotaDefault,
    QuotaAssignmentChange,
    QuotaPolicyAudit,
    QuotaSchedule,
    ReplaceQuotaScheduleRequest,
    SetClusterQuotaDefaultRequest,
)


PROFILE_ID = UUID(int=1)
START = "2026-12-10T00:00:00+00:00"
DEFAULT = {"cluster_name": "dev", "revision": 1, "profile_id": str(PROFILE_ID)}
SCHEDULE: dict[str, Any] = {
    "cluster_name": "dev",
    "org_name": "org",
    "revision": 1,
    "assignments": [
        {"profile_id": str(PROFILE_ID), "starts_at": START, "ends_at": None}
    ],
    "effective_profile": None,
    "next_transition": START,
}


@pytest.mark.parametrize("extra_fields", [False, True])
async def test_http_contract(aiohttp_server: AiohttpServer, extra_fields: bool) -> None:
    requests: list[tuple[str, str, dict[str, str], object]] = []

    async def handler(request: web.Request) -> web.Response:
        assert request.headers["Authorization"] == "Bearer test-token"
        body = await request.json() if request.can_read_body else None
        requests.append((request.method, request.path, dict(request.query), body))
        org = "/orgs/" in request.path
        snapshot = SCHEDULE if org else DEFAULT
        payload: dict[str, Any] = dict(snapshot)
        if request.path.endswith("/audit"):
            payload = {
                "id": 5,
                "cluster_name": "dev",
                "org_name": "org" if org else None,
                "actor": "user",
                "action": "replace" if org else "set_default",
                "recorded_at": START,
                "before": None,
                "after": snapshot,
            }
        elif request.path.endswith("/backfill"):
            payload = {"assigned": 3}
        if extra_fields:
            payload["future"] = "ignored"
        return web.json_response(
            [payload] if request.path.endswith("/audit") else payload
        )

    app = web.Application()
    app.router.add_route("*", "/apis/admin/v1/{path:.*}", handler)
    server = await aiohttp_server(app)
    change = ReplaceQuotaScheduleRequest(
        expected_revision=0, assignments=(QuotaAssignmentChange(profile_id=PROFILE_ID),)
    )
    async with AdminClient(
        base_url=server.make_url("/apis/admin/v1"), service_token="test-token"
    ) as client:
        assert (await client.get_cluster_quota_default("dev")).profile_id == PROFILE_ID
        await client.set_cluster_quota_default(
            "dev",
            SetClusterQuotaDefaultRequest(expected_revision=1, profile_id=PROFILE_ID),
        )
        await client.set_cluster_quota_default(
            "dev", SetClusterQuotaDefaultRequest(expected_revision=1, profile_id=None)
        )
        assert (
            await client.backfill_cluster_quota_default(
                "dev", BackfillQuotaSchedulesRequest(expected_revision=1)
            )
        ).assigned == 3
        assert (await client.get_org_quota_schedule("dev", "org")).revision == 1
        assert (
            await client.replace_org_quota_schedule("dev", "org", change)
        ).assignments[0].starts_at.isoformat() == START
        defaults = await client.get_cluster_quota_default_audit(
            "dev", after_id=4, limit=2
        )
        assert isinstance(defaults[0].after, ClusterQuotaDefault)
        history = await client.get_org_quota_schedule_audit(
            "dev", "org", after_id=4, limit=2
        )
        assert isinstance(history[0].after, QuotaSchedule)
        assert history[0].after.assignments[0].profile_id == PROFILE_ID
    default = "/apis/admin/v1/clusters/dev/quota_profile_default"
    schedule = "/apis/admin/v1/clusters/dev/orgs/org/quota_profiles"
    assert requests == [
        ("GET", default, {}, None),
        ("PUT", default, {}, {"expected_revision": 1, "profile_id": str(PROFILE_ID)}),
        ("PUT", default, {}, {"expected_revision": 1, "profile_id": None}),
        ("POST", default + "/backfill", {}, {"expected_revision": 1}),
        ("GET", schedule, {}, None),
        (
            "PUT",
            schedule,
            {},
            {
                "expected_revision": 0,
                "assignments": [
                    {"profile_id": str(PROFILE_ID), "starts_at": None, "ends_at": None}
                ],
            },
        ),
        ("GET", default + "/audit", {"after_id": "4", "limit": "2"}, None),
        ("GET", schedule + "/audit", {"after_id": "4", "limit": "2"}, None),
    ]


@pytest.mark.parametrize("status", [400, 401, 403, 404, 409, 503])
async def test_errors_not_retried(aiohttp_server: AiohttpServer, status: int) -> None:
    calls = 0

    async def handler(request: web.Request) -> web.Response:
        nonlocal calls
        calls += 1
        return web.json_response({"error": "quota policy conflict"}, status=status)

    app = web.Application()
    app.router.add_put("/clusters/dev/quota_profile_default", handler)
    server = await aiohttp_server(app)
    async with AdminClient(base_url=server.make_url("/")) as client:
        with pytest.raises(
            aiohttp.ClientResponseError, match="quota policy conflict"
        ) as exc:
            await client.set_cluster_quota_default(
                "dev",
                SetClusterQuotaDefaultRequest(
                    expected_revision=0, profile_id=PROFILE_ID
                ),
            )
        assert exc.value.status == status
    assert calls == 1


@pytest.mark.parametrize(
    "name", ["../other", ".", "..", "a/b", "a?x=1", "a#b", "%2e%2e", ""]
)
async def test_unsafe_names(name: str) -> None:
    async with AdminClient(base_url=URL("http://localhost:1/")) as client:
        with pytest.raises(ValueError, match="path segment"):
            await client.get_cluster_quota_default(name)
        with pytest.raises(ValueError, match="path segment"):
            await client.get_org_quota_schedule("dev", name)
        with pytest.raises(ValueError, match="path segment"):
            await client.get_org_quota_schedule(name, "org")


@pytest.mark.parametrize(
    "value",
    [
        0,
        1234567890,
        "1234567890",
        "2026-12-10",
        "2026-12-10T00:00:00",
        "2026-12-10T02:00:00+02:00",
        True,
    ],
)
@pytest.mark.parametrize("field", ["starts_at", "ends_at"])
def test_invalid_times(value: object, field: str) -> None:
    with pytest.raises(ValidationError):
        QuotaAssignmentChange.model_validate(
            {"profile_id": str(PROFILE_ID), field: value}
        )


def test_scheduled_request_serialization() -> None:
    change = QuotaAssignmentChange(
        profile_id=PROFILE_ID, starts_at=datetime(2026, 12, 10, tzinfo=timezone.utc)
    )
    assert change.model_dump(mode="json")["starts_at"] == START
    request = ReplaceQuotaScheduleRequest.model_validate(
        {
            "expected_revision": 3,
            "assignments": [
                {"profile_id": str(PROFILE_ID), "ends_at": START},
                {"profile_id": str(PROFILE_ID), "starts_at": START},
            ],
        }
    )
    assert request.assignments[0].ends_at == request.assignments[1].starts_at


@pytest.mark.parametrize("revision", [-1, True, "0", 0.0])
def test_invalid_revision(revision: object) -> None:
    with pytest.raises(ValidationError):
        SetClusterQuotaDefaultRequest.model_validate(
            {"expected_revision": revision, "profile_id": None}
        )


@pytest.mark.parametrize("count", [0, 101])
def test_schedule_length(count: int) -> None:
    with pytest.raises(ValidationError):
        ReplaceQuotaScheduleRequest(
            expected_revision=0,
            assignments=(QuotaAssignmentChange(profile_id=PROFILE_ID),) * count,
        )


@pytest.mark.parametrize(("after_id", "limit"), [(-1, 1), (2**63, 1), (0, 0), (0, 101)])
async def test_audit_bounds(after_id: int, limit: int) -> None:
    async with AdminClient(base_url=URL("http://localhost:1/")) as client:
        with pytest.raises(ValidationError):
            await client.get_cluster_quota_default_audit(
                "dev", after_id=after_id, limit=limit
            )


async def test_dummy_fixtures() -> None:
    async with AdminClient(base_url=None) as client:
        default = await client.get_cluster_quota_default("default")
        schedule = await client.get_org_quota_schedule("default", "org")
        assert schedule.effective_profile is not None
        assert schedule.effective_profile.id == default.profile_id
        assert schedule.assignments[0].profile_id == default.profile_id
        cleared = await client.set_cluster_quota_default(
            "default",
            SetClusterQuotaDefaultRequest(expected_revision=1, profile_id=None),
        )
        assert cleared.profile_id is None
        assert (
            await client.backfill_cluster_quota_default(
                "default", BackfillQuotaSchedulesRequest(expected_revision=1)
            )
        ).assigned == 1
        replaced = await client.replace_org_quota_schedule(
            "default",
            "org",
            ReplaceQuotaScheduleRequest(
                expected_revision=1,
                assignments=(QuotaAssignmentChange(profile_id=PROFILE_ID),),
            ),
        )
        assert replaced.revision == 2
        assert (await client.get_cluster_quota_default_audit("default"))[
            0
        ].after == default
        assert (await client.get_org_quota_schedule_audit("default", "org"))[
            0
        ].after == schedule
        assert (
            await client.get_org_quota_schedule_audit("default", "org", after_id=1)
            == []
        )


@pytest.mark.parametrize("side", ["before", "after"])
@pytest.mark.parametrize("org_name", [None, "org"])
def test_audit_scope_selects_state_type(side: str, org_name: str | None) -> None:
    # Both shapes are present, so union field-count scoring cannot select the type.
    state = {**SCHEDULE, **DEFAULT, "future": "ignored"}
    event = QuotaPolicyAudit.model_validate(
        {
            "id": 1,
            "cluster_name": "dev",
            "org_name": org_name,
            "actor": "user",
            "action": "replace" if org_name else "set_default",
            "recorded_at": START,
            "before": state if side == "before" else None,
            "after": state if side == "after" else None,
        },
        extra="ignore",
    )
    result = event.before if side == "before" else event.after
    if org_name is None:
        assert isinstance(result, ClusterQuotaDefault)
        assert result.profile_id == PROFILE_ID
    else:
        assert isinstance(result, QuotaSchedule)
        assert result.assignments[0].profile_id == PROFILE_ID
    assert "future" not in event.model_dump_json()


@pytest.mark.parametrize("side", ["before", "after"])
def test_invalid_schedule_audit_cannot_fall_back_to_default(side: str) -> None:
    state = {**SCHEDULE, "assignments": [{"profile_id": "invalid", "starts_at": START}]}
    with pytest.raises(ValidationError, match="profile_id"):
        QuotaPolicyAudit.model_validate(
            {
                "id": 1,
                "cluster_name": "dev",
                "org_name": "org",
                "actor": "user",
                "action": "replace",
                "recorded_at": START,
                "before": state if side == "before" else None,
                "after": state if side == "after" else None,
            },
            extra="ignore",
        )


def test_empty_audit_schedule_keeps_its_type() -> None:
    schedule = QuotaSchedule(cluster_name="dev", org_name="org")
    event = QuotaPolicyAudit(
        id=1,
        cluster_name="dev",
        org_name="org",
        actor="user",
        action="onboard",
        recorded_at=datetime(2026, 12, 10, tzinfo=timezone.utc),
        before=schedule,
        after=None,
    )
    parsed = QuotaPolicyAudit.model_validate_json(
        event.model_dump_json(), extra="ignore"
    )
    assert isinstance(parsed.before, QuotaSchedule)
    assert parsed.before.revision == 0
    assert parsed.before.assignments == ()
    assert parsed.after is None
