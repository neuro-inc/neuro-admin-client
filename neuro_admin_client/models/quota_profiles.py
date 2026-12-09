"""Typed requests and responses for quota profile management."""

from datetime import datetime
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

from .skus import SKUService, SKUUnit


QuotaName = Annotated[
    str, StringConstraints(strict=True, min_length=1, max_length=256, pattern=r"\S")
]
QuotaLimit = Annotated[Decimal, Field(ge=0, allow_inf_nan=False)]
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


__all__ = [
    "ProfileDefinition",
    "ProfileQuota",
    "QuotaPreview",
    "QuotaProfile",
    "QuotaProfileAudit",
    "QuotaProfileView",
    "QuotaWindow",
    "SKUSelector",
]
