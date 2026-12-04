"""Typed cluster SKU definitions and responses."""

from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, StringConstraints


SKUService = Literal["compute", "object", "block", "file", "k8s", "net", "ai"]
SKUUnit = Literal["hours", "gb", "gib", "tokens", "count", "gb_hours", "gib_hours"]
SKUText = Annotated[str, StringConstraints(strict=True, min_length=1)]


class SKUMetric(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    name: SKUText
    unit: SKUUnit


class SKUDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    service: SKUService
    tier: SKUText
    metric: SKUMetric
    internal_metric: SKUMetric
    name: SKUText
    description: SKUText | None = None


class ClusterSKU(SKUDefinition):
    id: UUID
    cluster_name: SKUText

    def as_definition(self) -> SKUDefinition:
        return SKUDefinition(
            service=self.service,
            tier=self.tier,
            metric=self.metric,
            internal_metric=self.internal_metric,
            name=self.name,
            description=self.description,
        )
