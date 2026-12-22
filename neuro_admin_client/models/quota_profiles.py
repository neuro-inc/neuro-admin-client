"""Typed requests and responses for quota profile management."""

from datetime import datetime, timedelta
from decimal import Decimal
from typing import Annotated, Literal
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    TypeAdapter,
    ValidationInfo,
    field_serializer,
    field_validator,
    model_validator,
)
from typing_extensions import Self
from yarl import URL

from .skus import ClusterSKU, SKUService, SKUUnit


QuotaName = Annotated[
    str, StringConstraints(strict=True, min_length=1, max_length=256, pattern=r"\S")
]
QuotaLimit = Annotated[Decimal, Field(ge=0, allow_inf_nan=False)]
_MAX_ASSIGNMENT_QUERY_BYTES = 7 * 1024
_name_text: TypeAdapter[str] = TypeAdapter(QuotaName)
_anchor_text: TypeAdapter[str] = TypeAdapter(
    Annotated[str, StringConstraints(strict=True, pattern=r"^\d{4}-\d{2}-\d{2}[Tt ]")]
)


class QuotaModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)


class SKUSelector(QuotaModel):
    sku_id: UUID | None = Field(default=None, exclude_if=lambda value: value is None)
    cluster_name: QuotaName | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    service: SKUService | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    tier: QuotaName | None = Field(default=None, exclude_if=lambda value: value is None)
    metric: QuotaName | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    internal_metric: QuotaName | None = Field(
        default=None, exclude_if=lambda value: value is None
    )

    @field_validator(
        "sku_id",
        "cluster_name",
        "service",
        "tier",
        "metric",
        "internal_metric",
        mode="before",
    )
    @classmethod
    def require_selector_text(cls, value: object, info: ValidationInfo) -> str | UUID:
        # Python callers can supply a UUID; JSON fields must contain nonempty text.
        if info.field_name == "sku_id" and isinstance(value, UUID):
            return value
        return _name_text.validate_python(value)

    @model_validator(mode="after")
    def validate_selection(self) -> Self:
        has_template_fields = any(
            value is not None
            for value in (
                self.cluster_name,
                self.service,
                self.tier,
                self.metric,
                self.internal_metric,
            )
        )
        if self.sku_id is None and not has_template_fields:
            msg = "A selector must contain at least one field."
            raise ValueError(msg)
        if self.sku_id is not None and has_template_fields:
            msg = "An exact SKU selector cannot contain template fields."
            raise ValueError(msg)
        return self

    def matches(self, sku: ClusterSKU) -> bool:
        """Match exact selector values, as the Admin quota preview does."""
        fields = {
            "sku_id": str(sku.id),
            "cluster_name": sku.cluster_name,
            "service": sku.service,
            "tier": sku.tier,
            "metric": sku.metric.name,
            "internal_metric": sku.internal_metric.name,
        }
        for key, value in self.model_dump(mode="json").items():
            if fields[key] != value:
                return False
        return True


class QuotaWindow(QuotaModel):
    kind: Literal["rolling", "fixed"]
    duration_seconds: Annotated[int, Field(strict=True, gt=0, le=315360000)]
    anchor: AwareDatetime | None = Field(
        default=None, exclude_if=lambda value: value is None
    )

    @field_validator("anchor", mode="before")
    @classmethod
    def require_datetime_anchor(cls, value: object) -> object:
        if value is None or isinstance(value, datetime):
            return value
        # Match the API's ISO date/time contract, without timestamp inference.
        return _anchor_text.validate_python(value)

    @model_validator(mode="after")
    def validate_anchor(self) -> Self:
        if self.kind == "fixed":
            offset = self.anchor.utcoffset() if self.anchor is not None else None
            if offset is None or offset.total_seconds() != 0:
                msg = "A fixed window requires a UTC anchor."
                raise ValueError(msg)
        elif self.anchor is not None:
            msg = "A rolling window cannot have an anchor."
            raise ValueError(msg)
        return self

    @field_serializer("anchor", when_used="json")
    def serialize_anchor(self, value: datetime | None) -> str | None:
        return value.isoformat() if value is not None else None


class ProfileQuota(QuotaModel):
    name: QuotaName
    selectors: Annotated[tuple[SKUSelector, ...], Field(min_length=1, max_length=100)]
    expected_unit: SKUUnit
    limit: QuotaLimit
    mode: Literal["hard", "soft"]
    window: QuotaWindow | None = None

    @field_validator("limit", mode="before")
    @classmethod
    def require_exact_limit(cls, value: object) -> object:
        if not isinstance(value, str | Decimal):
            msg = "The limit must be an exact decimal string or Decimal."
            raise ValueError(msg)
        return value


class QuotaPreview(QuotaModel):
    quota: str
    sku_ids: tuple[UUID, ...]
    empty_selector_indexes: tuple[int, ...]
    incompatible_sku_ids: tuple[UUID, ...]


class ProfileDefinition(QuotaModel):
    name: QuotaName
    cluster_name: QuotaName | None = None
    quotas: Annotated[tuple[ProfileQuota, ...], Field(min_length=1, max_length=100)]

    @model_validator(mode="after")
    def validate_quotas(self) -> Self:
        if len({quota.name for quota in self.quotas}) != len(self.quotas):
            msg = "Quota names must be unique within a profile."
            raise ValueError(msg)
        for quota in self.quotas:
            for selector in quota.selectors:
                if selector.sku_id is not None and self.cluster_name is None:
                    msg = "Exact SKU selectors require a cluster profile."
                    raise ValueError(msg)
                if (
                    selector.cluster_name is not None
                    and selector.cluster_name != self.cluster_name
                ):
                    msg = "The selector cluster must match the profile cluster."
                    raise ValueError(msg)
        return self


class QuotaProfile(ProfileDefinition):
    id: UUID
    version: Annotated[int, Field(strict=True, gt=0)]
    status: Literal["draft", "confirmed"]
    created_at: AwareDatetime
    updated_at: AwareDatetime
    confirmed_at: AwareDatetime | None = None
    source_id: UUID | None = None

    def as_definition(self) -> ProfileDefinition:
        return ProfileDefinition(
            name=self.name, cluster_name=self.cluster_name, quotas=self.quotas
        )

    @field_serializer("created_at", "updated_at", "confirmed_at", when_used="json")
    def serialize_timestamp(self, value: datetime | None) -> str | None:
        return value.isoformat() if value is not None else None


class QuotaProfileView(QuotaProfile):
    preview: tuple[QuotaPreview, ...]


class QuotaProfileAudit(QuotaModel):
    id: int
    profile_id: UUID
    actor: str
    action: Literal["create", "update", "duplicate", "confirm", "delete"]
    recorded_at: AwareDatetime
    before: QuotaProfile | None
    after: QuotaProfile | None

    @field_serializer("recorded_at", when_used="json")
    def serialize_timestamp(self, value: datetime) -> str:
        return value.isoformat()


PolicyRevision = Annotated[int, Field(strict=True, ge=0)]


class QuotaAssignmentChange(QuotaModel):
    profile_id: UUID
    starts_at: AwareDatetime | None = None
    ends_at: AwareDatetime | None = None

    @field_validator("starts_at", "ends_at", mode="before")
    @classmethod
    def require_datetime(cls, value: object) -> object:
        if value is None or isinstance(value, datetime):
            return value
        return _anchor_text.validate_python(value)

    @field_validator("starts_at", "ends_at")
    @classmethod
    def require_utc(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.utcoffset() != timedelta(0):
            msg = "Assignment times must use UTC."
            raise ValueError(msg)
        return value

    @field_serializer("starts_at", "ends_at", when_used="json")
    def serialize_timestamp(self, value: datetime | None) -> str | None:
        return value.isoformat() if value is not None else None


class QuotaAssignment(QuotaAssignmentChange):
    starts_at: AwareDatetime


class QuotaSchedule(QuotaModel):
    cluster_name: str
    org_name: str
    revision: PolicyRevision = 0
    assignments: tuple[QuotaAssignment, ...] = ()


class QuotaScheduleView(QuotaSchedule):
    effective_profile: QuotaProfileView | None = None
    next_transition: AwareDatetime | None = None


class QuotaRuntimeView(QuotaScheduleView):
    evaluated_at: AwareDatetime


class QuotaRuntimePolicy(QuotaModel):
    cluster_name: str
    org_name: str
    revision: PolicyRevision
    effective_profile: QuotaProfileView | None
    next_transition: AwareDatetime | None
    evaluated_at: AwareDatetime


class QuotaRuntimePage(QuotaModel):
    cluster_name: str
    items: tuple[QuotaRuntimePolicy, ...]
    next_org_name: QuotaName | None = None


class QuotaProfileReference(QuotaModel):
    id: UUID
    name: str


class QuotaAssignmentSummary(QuotaModel):
    cluster_name: str
    org_name: str
    revision: PolicyRevision = 0
    effective_profile: QuotaProfileReference | None = None
    next_transition: AwareDatetime | None = None


class QuotaAssignmentPair(QuotaModel):
    cluster_name: QuotaName
    org_name: QuotaName


class QuotaAssignmentPage(QuotaModel):
    items: tuple[QuotaAssignmentSummary, ...]
    next_pair: QuotaAssignmentPair | None = None
    evaluated_at: AwareDatetime


class QuotaRuntimeQuery(QuotaModel):
    next_org_name: QuotaName | None = None
    page_size: Annotated[int, Field(strict=True, ge=1, le=100)] = 100

    @field_validator("next_org_name")
    @classmethod
    def reject_nul(cls, value: str | None) -> str | None:
        if value is not None and "\x00" in value:
            msg = "Names must not contain NUL characters."
            raise ValueError(msg)
        return value


class QuotaAssignmentsQuery(QuotaModel):
    cluster_name: Annotated[tuple[QuotaName, ...], Field(max_length=100)] = ()
    org_name: Annotated[tuple[QuotaName, ...], Field(max_length=100)] = ()
    next_cluster_name: QuotaName | None = None
    next_org_name: QuotaName | None = None
    page_size: Annotated[int, Field(strict=True, ge=1, le=100)] = 100

    @field_validator("cluster_name", "org_name", "next_cluster_name", "next_org_name")
    @classmethod
    def reject_nul(
        cls, value: tuple[str, ...] | str | None
    ) -> tuple[str, ...] | str | None:
        names = value if isinstance(value, tuple) else (value,)
        for name in names:
            if name is not None and "\x00" in name:
                msg = "Names must not contain NUL characters."
                raise ValueError(msg)
        return value

    def to_query_params(self) -> dict[str, str | int | tuple[str, ...]]:
        params: dict[str, str | int | tuple[str, ...]] = self.model_dump(
            exclude_none=True
        )
        # Measure the same percent encoding used by the HTTP transport.
        encoded = URL.build(query=params).raw_query_string.encode("ascii")
        if len(encoded) > _MAX_ASSIGNMENT_QUERY_BYTES:
            msg = (
                "Encoded assignment query exceeds "
                f"{_MAX_ASSIGNMENT_QUERY_BYTES} bytes. "
                "Request fewer organizations or clusters."
            )
            raise ValueError(msg)
        return params


class ClusterQuotaDefault(QuotaModel):
    cluster_name: str
    revision: PolicyRevision = 0
    profile_id: UUID | None = None


class QuotaPolicyAudit(QuotaModel):
    id: int
    cluster_name: str
    org_name: str | None
    actor: str
    action: str
    recorded_at: AwareDatetime
    before: QuotaSchedule | ClusterQuotaDefault | None
    after: QuotaSchedule | ClusterQuotaDefault | None

    @field_validator("before", "after", mode="before")
    @classmethod
    def parse_state(
        cls, value: object, info: ValidationInfo
    ) -> QuotaSchedule | ClusterQuotaDefault | None:
        if value is None:
            return None
        # Audit scope selects the response type; unknown response fields are ignored.
        if info.data.get("org_name") is None:
            return ClusterQuotaDefault.model_validate(value, extra="ignore")
        return QuotaSchedule.model_validate(value, extra="ignore")


class ReplaceQuotaScheduleRequest(QuotaModel):
    expected_revision: PolicyRevision
    assignments: Annotated[
        tuple[QuotaAssignmentChange, ...], Field(min_length=1, max_length=100)
    ]


class SetClusterQuotaDefaultRequest(QuotaModel):
    expected_revision: PolicyRevision
    profile_id: UUID | None


class BackfillQuotaSchedulesRequest(QuotaModel):
    expected_revision: PolicyRevision


class QuotaBackfillResult(QuotaModel):
    assigned: Annotated[int, Field(strict=True, ge=0)]


class QuotaAuditQuery(QuotaModel):
    after_id: Annotated[int, Field(strict=True, ge=0, le=2**63 - 1)] = 0
    limit: Annotated[int, Field(strict=True, ge=1, le=100)] = 100


__all__ = [
    "BackfillQuotaSchedulesRequest",
    "ClusterQuotaDefault",
    "ProfileDefinition",
    "ProfileQuota",
    "QuotaAssignment",
    "QuotaAssignmentChange",
    "QuotaAssignmentPage",
    "QuotaAssignmentPair",
    "QuotaAssignmentSummary",
    "QuotaBackfillResult",
    "QuotaPolicyAudit",
    "QuotaPreview",
    "QuotaProfile",
    "QuotaProfileAudit",
    "QuotaProfileReference",
    "QuotaProfileView",
    "QuotaRuntimePage",
    "QuotaRuntimePolicy",
    "QuotaRuntimeView",
    "QuotaSchedule",
    "QuotaScheduleView",
    "QuotaWindow",
    "ReplaceQuotaScheduleRequest",
    "SKUSelector",
    "SetClusterQuotaDefaultRequest",
]
