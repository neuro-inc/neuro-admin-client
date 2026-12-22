from __future__ import annotations

import abc
import asyncio
import re
from abc import abstractmethod
from collections.abc import AsyncIterator, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from decimal import Decimal
from types import TracebackType
from typing import Any, Literal, overload
from uuid import UUID

import aiohttp
from aiohttp.hdrs import AUTHORIZATION
from multidict import CIMultiDict
from pydantic import TypeAdapter
from typing_extensions import Self
from yarl import URL, Query

from neuro_admin_client.bearer_auth import BearerAuth
from neuro_admin_client.entities import (
    Balance,
    Cluster,
    ClusterUser,
    ClusterUserRoleType,
    ClusterUserWithInfo,
    Org,
    OrgCluster,
    OrgNotificationIntervals,
    OrgUser,
    OrgUserRoleType,
    OrgUserWithInfo,
    Permission,
    Project,
    ProjectUser,
    ProjectUserRoleType,
    ProjectUserWithInfo,
    Quota,
    User,
    UserInfo,
)

from .models import (
    BackfillQuotaSchedulesRequest,
    ClusterQuotaDefault,
    ClusterSKU,
    ProfileDefinition,
    ProfileQuota,
    QuotaAssignment,
    QuotaAssignmentPage,
    QuotaAssignmentPair,
    QuotaAssignmentSummary,
    QuotaBackfillResult,
    QuotaPolicyAudit,
    QuotaPreview,
    QuotaProfile,
    QuotaProfileAudit,
    QuotaProfileReference,
    QuotaProfileView,
    QuotaRuntimePage,
    QuotaRuntimePolicy,
    QuotaRuntimeView,
    QuotaScheduleView,
    ReplaceQuotaScheduleRequest,
    SetClusterQuotaDefaultRequest,
    SKUDefinition,
    SKUMetric,
    SKUSelector,
)
from .models.quota_profiles import (
    QuotaAssignmentsQuery,
    QuotaAuditQuery,
    QuotaRuntimeQuery,
)


_EMPTY_QUOTA = Quota()
_EMPTY_BALANCE = Balance()
_CLUSTER_SKUS_ADAPTER = TypeAdapter(list[ClusterSKU])
_SKU_DEFINITION_ADAPTER = TypeAdapter(SKUDefinition)
_QUOTA_PROFILES_ADAPTER = TypeAdapter(list[QuotaProfileView])
_PROFILE_DEFINITION_ADAPTER = TypeAdapter(ProfileDefinition)
_QUOTA_POLICY_AUDIT_ADAPTER = TypeAdapter(list[QuotaPolicyAudit])
_QUOTA_PROFILE_AUDIT_ADAPTER = TypeAdapter(list[QuotaProfileAudit])


def _to_query_bool(flag: bool) -> str:
    return str(flag).lower()


@dataclass(frozen=True)
class GetUserResponse:
    user: User
    orgs: list[OrgUser] = field(default_factory=list)
    clusters: list[ClusterUser] = field(default_factory=list)
    projects: list[ProjectUser] = field(default_factory=list)


GetUserRet = (
    User
    | tuple[User, list[ClusterUser]]
    | tuple[User, list[ProjectUser]]
    | tuple[User, list[ClusterUser], list[ProjectUser]]
    | GetUserResponse
)


class AdminClientABC(abc.ABC):
    @abstractmethod
    async def get_cluster_quota_default(
        self, cluster_name: str
    ) -> ClusterQuotaDefault: ...

    @abstractmethod
    async def set_cluster_quota_default(
        self, cluster_name: str, request: SetClusterQuotaDefaultRequest
    ) -> ClusterQuotaDefault: ...

    @abstractmethod
    async def backfill_cluster_quota_default(
        self, cluster_name: str, request: BackfillQuotaSchedulesRequest
    ) -> QuotaBackfillResult: ...

    @abstractmethod
    async def list_quota_assignments(
        self,
        *,
        cluster_names: Sequence[str] = (),
        org_names: Sequence[str] = (),
        next_pair: QuotaAssignmentPair | None = None,
        page_size: int = 100,
    ) -> QuotaAssignmentPage: ...

    @abstractmethod
    async def list_cluster_quota_runtime(
        self,
        cluster_name: str,
        *,
        next_org_name: str | None = None,
        page_size: int = 100,
    ) -> QuotaRuntimePage: ...

    @abstractmethod
    async def get_org_quota_runtime(
        self, cluster_name: str, org_name: str
    ) -> QuotaRuntimeView: ...

    @abstractmethod
    async def get_org_quota_schedule(
        self, cluster_name: str, org_name: str
    ) -> QuotaScheduleView: ...

    @abstractmethod
    async def replace_org_quota_schedule(
        self, cluster_name: str, org_name: str, request: ReplaceQuotaScheduleRequest
    ) -> QuotaScheduleView: ...

    @abstractmethod
    async def get_cluster_quota_default_audit(
        self, cluster_name: str, *, after_id: int = 0, limit: int = 100
    ) -> list[QuotaPolicyAudit]: ...

    @abstractmethod
    async def get_org_quota_schedule_audit(
        self, cluster_name: str, org_name: str, *, after_id: int = 0, limit: int = 100
    ) -> list[QuotaPolicyAudit]: ...

    @abstractmethod
    async def list_cluster_skus(self, cluster_name: str) -> list[ClusterSKU]: ...

    @abstractmethod
    async def get_cluster_sku(self, cluster_name: str, sku_id: UUID) -> ClusterSKU: ...

    @abstractmethod
    async def create_cluster_sku(
        self, cluster_name: str, definition: SKUDefinition
    ) -> ClusterSKU: ...

    @abstractmethod
    async def update_cluster_sku(
        self, cluster_name: str, sku_id: UUID, definition: SKUDefinition
    ) -> ClusterSKU: ...

    @abstractmethod
    async def delete_cluster_sku(self, cluster_name: str, sku_id: UUID) -> None: ...

    @abstractmethod
    async def list_quota_profiles(self) -> list[QuotaProfileView]: ...

    @abstractmethod
    async def get_quota_profile(self, profile_id: UUID) -> QuotaProfileView: ...

    @abstractmethod
    async def create_quota_profile(
        self, definition: ProfileDefinition
    ) -> QuotaProfileView: ...

    @abstractmethod
    async def update_quota_profile(
        self, profile_id: UUID, definition: ProfileDefinition
    ) -> QuotaProfileView: ...

    @abstractmethod
    async def delete_quota_profile(self, profile_id: UUID) -> None: ...

    @abstractmethod
    async def duplicate_quota_profile(
        self, profile_id: UUID, *, name: str | None = None
    ) -> QuotaProfileView: ...

    @abstractmethod
    async def confirm_quota_profile(self, profile_id: UUID) -> QuotaProfileView: ...

    @abstractmethod
    async def get_quota_profile_audit(
        self, profile_id: UUID
    ) -> list[QuotaProfileAudit]: ...

    @abstractmethod
    async def __aenter__(self) -> Self:
        pass

    @abstractmethod
    async def __aexit__(
        self,
        exc_typ: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        pass

    @abstractmethod
    async def aclose(self) -> None:
        pass

    @abstractmethod
    async def list_users(self) -> list[User]: ...

    @overload
    async def get_user(self, name: str) -> User: ...

    @overload
    async def get_user(self, name: str, *, headers: CIMultiDict[str]) -> User: ...

    @overload
    async def get_user(
        self, name: str, *, include_clusters: Literal[True]
    ) -> tuple[User, list[ClusterUser]]: ...

    @overload
    async def get_user(
        self, name: str, *, include_projects: Literal[True]
    ) -> tuple[User, list[ProjectUser]]: ...

    @overload
    async def get_user(
        self,
        name: str,
        *,
        include_orgs: Literal[True],
        include_clusters: bool = False,
        include_projects: bool = False,
    ) -> GetUserResponse: ...

    @abstractmethod
    async def get_user(
        self,
        name: str,
        *,
        headers: CIMultiDict[str] | None = None,
        include_orgs: bool = False,
        include_clusters: bool = False,
        include_projects: bool = False,
    ) -> GetUserRet: ...

    @abstractmethod
    async def get_user_with_clusters(
        self, name: str
    ) -> tuple[User, list[ClusterUser]]: ...

    @abstractmethod
    async def create_user(
        self,
        name: str,
        email: str,
        first_name: str | None = None,
        last_name: str | None = None,
        skip_auto_add_to_clusters: bool = False,
    ) -> User: ...

    @abstractmethod
    async def update_user(
        self,
        user: User,
    ) -> None: ...

    @abstractmethod
    async def list_clusters(self) -> list[Cluster]: ...

    @abstractmethod
    async def get_cluster(self, name: str) -> Cluster: ...

    @abstractmethod
    async def create_cluster(
        self,
        name: str,
        headers: CIMultiDict[str] | None = None,
        default_credits: Decimal | None = None,
        default_quota: Quota = _EMPTY_QUOTA,
        default_role: ClusterUserRoleType = ClusterUserRoleType.USER,
    ) -> Cluster: ...

    @abstractmethod
    async def update_cluster(
        self,
        cluster: Cluster,
    ) -> None: ...

    @abstractmethod
    async def delete_cluster(self, name: str) -> Cluster: ...

    @overload
    async def list_cluster_users(
        self,
        cluster_name: str,
        with_user_info: Literal[True],
        org_name: str | None = None,
    ) -> list[ClusterUserWithInfo]: ...

    @overload
    async def list_cluster_users(
        self,
        cluster_name: str,
        with_user_info: Literal[False] = ...,
        org_name: str | None = None,
    ) -> list[ClusterUser]: ...

    @abstractmethod
    async def list_cluster_users(
        self,
        cluster_name: str,
        with_user_info: bool = False,
        org_name: str | None = None,
    ) -> list[ClusterUser] | list[ClusterUserWithInfo]: ...

    @overload
    async def get_cluster_user(
        self,
        cluster_name: str,
        user_name: str,
        with_user_info: Literal[True] = ...,
        org_name: str | None = None,
    ) -> ClusterUserWithInfo: ...

    @overload
    async def get_cluster_user(
        self,
        cluster_name: str,
        user_name: str,
        with_user_info: Literal[False] = ...,
        org_name: str | None = None,
    ) -> ClusterUser: ...

    @abstractmethod
    async def get_cluster_user(
        self,
        cluster_name: str,
        user_name: str,
        with_user_info: bool = False,
        org_name: str | None = None,
    ) -> ClusterUser | ClusterUserWithInfo: ...

    @overload
    async def create_cluster_user(
        self,
        cluster_name: str,
        user_name: str,
        role: ClusterUserRoleType,
        *,
        with_user_info: Literal[True],
        quota: Quota | None = None,
        balance: Balance | None = None,
        org_name: str | None = None,
    ) -> ClusterUserWithInfo: ...

    @overload
    async def create_cluster_user(
        self,
        cluster_name: str,
        user_name: str,
        role: ClusterUserRoleType,
        *,
        with_user_info: Literal[False] = ...,
        quota: Quota | None = None,
        balance: Balance | None = None,
        org_name: str | None = None,
    ) -> ClusterUser: ...

    @abstractmethod
    async def create_cluster_user(
        self,
        cluster_name: str,
        user_name: str,
        role: ClusterUserRoleType,
        *,
        quota: Quota | None = None,
        balance: Balance | None = None,
        with_user_info: bool = False,
        org_name: str | None = None,
    ) -> ClusterUser | ClusterUserWithInfo: ...

    @overload
    async def update_cluster_user(
        self, cluster_user: ClusterUser, with_user_info: Literal[True]
    ) -> ClusterUserWithInfo: ...

    @overload
    async def update_cluster_user(
        self, cluster_user: ClusterUser, with_user_info: Literal[False] = ...
    ) -> ClusterUser: ...

    @abstractmethod
    async def update_cluster_user(
        self, cluster_user: ClusterUser, with_user_info: bool = False
    ) -> ClusterUser | ClusterUserWithInfo: ...

    @abstractmethod
    async def delete_cluster_user(
        self, cluster_name: str, user_name: str, org_name: str | None = None
    ) -> None: ...

    @overload
    async def update_cluster_user_quota(
        self,
        cluster_name: str,
        user_name: str,
        quota: Quota,
        *,
        with_user_info: Literal[True],
        idempotency_key: str | None = None,
        org_name: str | None = None,
    ) -> ClusterUserWithInfo: ...

    @overload
    async def update_cluster_user_quota(
        self,
        cluster_name: str,
        user_name: str,
        quota: Quota,
        *,
        with_user_info: Literal[False] = ...,
        idempotency_key: str | None = None,
        org_name: str | None = None,
    ) -> ClusterUser: ...

    @abstractmethod
    async def update_cluster_user_quota(
        self,
        cluster_name: str,
        user_name: str,
        quota: Quota,
        *,
        with_user_info: bool = False,
        idempotency_key: str | None = None,
        org_name: str | None = None,
    ) -> ClusterUser | ClusterUserWithInfo: ...

    @overload
    async def update_cluster_user_quota_by_delta(
        self,
        cluster_name: str,
        user_name: str,
        delta: Quota,
        *,
        with_user_info: Literal[True],
        idempotency_key: str | None = None,
        org_name: str | None = None,
    ) -> ClusterUserWithInfo: ...

    @overload
    async def update_cluster_user_quota_by_delta(
        self,
        cluster_name: str,
        user_name: str,
        delta: Quota,
        *,
        with_user_info: Literal[False] = ...,
        idempotency_key: str | None = None,
        org_name: str | None = None,
    ) -> ClusterUser: ...

    @abstractmethod
    async def update_cluster_user_quota_by_delta(
        self,
        cluster_name: str,
        user_name: str,
        delta: Quota,
        *,
        with_user_info: bool = False,
        idempotency_key: str | None = None,
        org_name: str | None = None,
    ) -> ClusterUser | ClusterUserWithInfo: ...

    @abstractmethod
    async def charge_org_cluster(
        self,
        cluster_name: str,
        org_name: str,
        amount: Decimal,
        *,
        idempotency_key: str | None = None,
    ) -> OrgCluster: ...

    @abstractmethod
    async def create_org_cluster(
        self,
        cluster_name: str,
        org_name: str,
        quota: Quota = _EMPTY_QUOTA,
        balance: Balance = _EMPTY_BALANCE,
        default_quota: Quota = _EMPTY_QUOTA,
        default_credits: Decimal | None = None,
        default_role: ClusterUserRoleType = ClusterUserRoleType.USER,
        storage_size: int | None = None,
    ) -> OrgCluster: ...

    @abstractmethod
    async def list_org_clusters(self, cluster_name: str) -> list[OrgCluster]: ...

    @abstractmethod
    async def get_org_cluster(
        self,
        cluster_name: str,
        org_name: str,
    ) -> OrgCluster: ...

    @abstractmethod
    async def update_org_cluster(self, org_cluster: OrgCluster) -> None: ...

    @abstractmethod
    async def delete_org_cluster(
        self,
        cluster_name: str,
        org_name: str,
    ) -> None: ...

    @abstractmethod
    async def update_org_cluster_defaults(
        self,
        cluster_name: str,
        org_name: str,
        default_quota: Quota = _EMPTY_QUOTA,
        default_credits: Decimal | None = None,
        default_role: ClusterUserRoleType = ClusterUserRoleType.USER,
    ) -> OrgCluster: ...

    @abstractmethod
    async def update_org_cluster_quota(
        self,
        cluster_name: str,
        org_name: str,
        quota: Quota,
        *,
        idempotency_key: str | None = None,
    ) -> OrgCluster: ...

    @abstractmethod
    async def update_org_cluster_quota_by_delta(
        self,
        cluster_name: str,
        org_name: str,
        delta: Quota,
        *,
        idempotency_key: str | None = None,
    ) -> OrgCluster: ...

    @abstractmethod
    async def update_org_cluster_balance(
        self,
        cluster_name: str,
        org_name: str,
        credits: Decimal | None,
        *,
        idempotency_key: str | None = None,
    ) -> OrgCluster: ...

    @abstractmethod
    async def update_org_cluster_balance_by_delta(
        self,
        cluster_name: str,
        org_name: str,
        delta: Decimal,
        *,
        idempotency_key: str | None = None,
    ) -> OrgCluster: ...

    @abstractmethod
    async def list_orgs(self) -> list[Org]: ...

    @abstractmethod
    async def get_org(self, name: str) -> Org: ...

    @abstractmethod
    async def create_org(
        self,
        name: str,
        skip_auto_add_to_clusters: bool = False,
        user_default_credits: Decimal | None = None,
    ) -> Org: ...

    @abstractmethod
    async def delete_org(self, name: str) -> Org: ...

    @abstractmethod
    async def charge_org(
        self,
        org_name: str,
        amount: Decimal,
        *,
        idempotency_key: str | None = None,
    ) -> Org: ...

    @abstractmethod
    async def update_org_balance(
        self,
        org_name: str,
        credits: Decimal | None,
        *,
        idempotency_key: str | None = None,
    ) -> Org: ...

    @abstractmethod
    async def update_org_balance_by_delta(
        self,
        org_name: str,
        delta: Decimal,
        *,
        idempotency_key: str | None = None,
    ) -> Org: ...

    @abstractmethod
    async def update_org_defaults(
        self,
        org_name: str,
        user_default_credits: Decimal | None,
        notification_intervals: OrgNotificationIntervals | None = None,
    ) -> Org: ...

    @abstractmethod
    async def update_org(
        self,
        org_name: str,
        user_default_credits: Decimal | None,
        notification_intervals: OrgNotificationIntervals | None = None,
    ) -> Org:
        """
        Updates an organizations.
        :param org_name:
            Will be used to identify an org.
            A name itself won't be updated
        :param user_default_credits:
            A decimal value which will be used as a default balance
            for all the users created in the future.
            Can be `None` to disable such functionality for the organization
        :param notification_intervals:
            An instance of notification intervals object.
            See a docstring of `OrgNotificationIntervals` for more details
        """

    #  org user

    @overload
    async def list_org_users(
        self,
        org_name: str,
        with_user_info: Literal[True],
        roles: list[OrgUserRoleType] | None = None,
    ) -> list[OrgUserWithInfo]: ...

    @overload
    async def list_org_users(
        self,
        org_name: str,
        with_user_info: Literal[False] = ...,
        roles: list[OrgUserRoleType] | None = None,
    ) -> list[OrgUser]: ...

    @abstractmethod
    async def list_org_users(
        self,
        org_name: str,
        with_user_info: bool = False,
        roles: list[OrgUserRoleType] | None = None,
    ) -> list[OrgUser] | list[OrgUserWithInfo]: ...

    @overload
    async def get_org_user(
        self, org_name: str, user_name: str, with_user_info: Literal[True]
    ) -> OrgUserWithInfo: ...

    @overload
    async def get_org_user(
        self, org_name: str, user_name: str, with_user_info: Literal[False] = ...
    ) -> OrgUser: ...

    @abstractmethod
    async def get_org_user(
        self, org_name: str, user_name: str, with_user_info: bool = False
    ) -> OrgUser | OrgUserWithInfo: ...

    @overload
    async def create_org_user(
        self,
        org_name: str,
        user_name: str,
        role: OrgUserRoleType,
        with_user_info: Literal[True],
    ) -> OrgUserWithInfo: ...

    @overload
    async def create_org_user(
        self,
        org_name: str,
        user_name: str,
        role: OrgUserRoleType,
        with_user_info: Literal[False] = ...,
    ) -> OrgUser: ...

    @abstractmethod
    async def create_org_user(
        self,
        org_name: str,
        user_name: str,
        role: OrgUserRoleType,
        with_user_info: bool = False,
    ) -> OrgUser | OrgUserWithInfo: ...

    @overload
    async def update_org_user(
        self, org_user: OrgUser, with_user_info: Literal[True]
    ) -> OrgUserWithInfo: ...

    @overload
    async def update_org_user(
        self, org_user: OrgUser, with_user_info: Literal[False] = ...
    ) -> OrgUser: ...

    @abstractmethod
    async def update_org_user(
        self, org_user: OrgUser, with_user_info: bool = False
    ) -> OrgUser | OrgUserWithInfo: ...

    @overload
    async def update_org_user_balance(
        self,
        org_name: str,
        user_name: str,
        credits: Decimal | None,
        *,
        with_user_info: Literal[True],
        idempotency_key: str | None = None,
    ) -> OrgUserWithInfo: ...

    @overload
    async def update_org_user_balance(
        self,
        org_name: str,
        user_name: str,
        credits: Decimal | None,
        *,
        with_user_info: Literal[False] = ...,
        idempotency_key: str | None = None,
    ) -> OrgUser: ...

    @abstractmethod
    async def update_org_user_balance(
        self,
        org_name: str,
        user_name: str,
        credits: Decimal | None,
        *,
        with_user_info: bool = False,
        idempotency_key: str | None = None,
    ) -> OrgUser | OrgUserWithInfo: ...

    @overload
    async def update_org_user_balance_by_delta(
        self,
        org_name: str,
        user_name: str,
        delta: Decimal,
        *,
        with_user_info: Literal[True],
        idempotency_key: str | None = None,
    ) -> OrgUserWithInfo: ...

    @overload
    async def update_org_user_balance_by_delta(
        self,
        org_name: str,
        user_name: str,
        delta: Decimal,
        *,
        with_user_info: Literal[False] = ...,
        idempotency_key: str | None = None,
    ) -> OrgUser: ...

    @abstractmethod
    async def update_org_user_balance_by_delta(
        self,
        org_name: str,
        user_name: str,
        delta: Decimal,
        *,
        with_user_info: bool = False,
        idempotency_key: str | None = None,
    ) -> OrgUser | OrgUserWithInfo: ...

    @overload
    async def charge_org_user(
        self,
        org_name: str,
        user_name: str,
        amount: Decimal,
        *,
        with_user_info: Literal[True],
        idempotency_key: str | None = None,
    ) -> OrgUserWithInfo: ...

    @overload
    async def charge_org_user(
        self,
        org_name: str,
        user_name: str,
        amount: Decimal,
        *,
        with_user_info: Literal[False] = ...,
        idempotency_key: str | None = None,
    ) -> OrgUser: ...

    @abstractmethod
    async def charge_org_user(
        self,
        org_name: str,
        user_name: str,
        amount: Decimal,
        *,
        with_user_info: bool = False,
        idempotency_key: str | None = None,
    ) -> OrgUser | OrgUserWithInfo: ...

    @abstractmethod
    async def delete_org_user(self, org_name: str, user_name: str) -> None: ...

    # projects

    @abstractmethod
    async def create_project(
        self,
        name: str,
        cluster_name: str,
        org_name: str | None,
        is_default: bool = False,
        default_role: ProjectUserRoleType = ProjectUserRoleType.WRITER,
        has_virtual_kube: bool | None = None,
    ) -> Project: ...

    @abstractmethod
    async def list_projects(
        self, cluster_name: str, org_name: str | None = None
    ) -> list[Project]: ...

    @abstractmethod
    async def get_project(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
    ) -> Project: ...

    @abstractmethod
    async def update_project(self, project: Project) -> None: ...

    @abstractmethod
    async def delete_project(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
    ) -> None: ...

    #  project user

    @overload
    async def list_project_users(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        with_user_info: Literal[True],
    ) -> list[ProjectUserWithInfo]: ...

    @overload
    async def list_project_users(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        with_user_info: Literal[False] = ...,
    ) -> list[ProjectUser]: ...

    @abstractmethod
    async def list_project_users(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        with_user_info: bool = False,
    ) -> list[ProjectUser] | list[ProjectUserWithInfo]: ...

    @overload
    async def get_project_user(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        user_name: str,
        with_user_info: Literal[True],
    ) -> ProjectUserWithInfo: ...

    @overload
    async def get_project_user(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        user_name: str,
        with_user_info: Literal[False] = ...,
    ) -> ProjectUser: ...

    @abstractmethod
    async def get_project_user(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        user_name: str,
        with_user_info: bool = False,
    ) -> ProjectUser | ProjectUserWithInfo: ...

    @overload
    async def create_project_user(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        user_name: str,
        *,
        with_user_info: Literal[True],
        role: ProjectUserRoleType | None = None,
    ) -> ProjectUserWithInfo: ...

    @overload
    async def create_project_user(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        user_name: str,
        *,
        with_user_info: Literal[False] = ...,
        role: ProjectUserRoleType | None = None,
    ) -> ProjectUser: ...

    @abstractmethod
    async def create_project_user(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        user_name: str,
        *,
        with_user_info: bool = False,
        role: ProjectUserRoleType | None = None,
    ) -> ProjectUser | ProjectUserWithInfo: ...

    @abstractmethod
    async def update_project_user(self, project_user: ProjectUser) -> None: ...

    @abstractmethod
    async def delete_project_user(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        user_name: str,
    ) -> None: ...

    # OLD API:

    @abstractmethod
    async def add_debt(
        self,
        cluster_name: str,
        credits: Decimal,
        idempotency_key: str,
        org_name: str | None = None,
        user_name: str | None = None,
    ) -> None: ...


class InvalidPermissionResponse(ValueError):
    """Admin returned an invalid permission response."""


class AdminClientBase:
    async def get_cluster_quota_default(self, cluster_name: str) -> ClusterQuotaDefault:
        async with self._request_with_error_details(
            "GET",
            self._quota_default_path(cluster_name),
        ) as resp:
            return ClusterQuotaDefault.model_validate(await resp.json(), extra="ignore")

    async def set_cluster_quota_default(
        self, cluster_name: str, request: SetClusterQuotaDefaultRequest
    ) -> ClusterQuotaDefault:
        async with self._request_with_error_details(
            "PUT",
            self._quota_default_path(cluster_name),
            json=request.model_dump(mode="json"),
        ) as resp:
            return ClusterQuotaDefault.model_validate(await resp.json(), extra="ignore")

    async def backfill_cluster_quota_default(
        self, cluster_name: str, request: BackfillQuotaSchedulesRequest
    ) -> QuotaBackfillResult:
        async with self._request_with_error_details(
            "POST",
            self._quota_default_path(cluster_name) + "/backfill",
            json=request.model_dump(mode="json"),
        ) as resp:
            return QuotaBackfillResult.model_validate(await resp.json(), extra="ignore")

    async def list_quota_assignments(
        self,
        *,
        cluster_names: Sequence[str] = (),
        org_names: Sequence[str] = (),
        next_pair: QuotaAssignmentPair | None = None,
        page_size: int = 100,
    ) -> QuotaAssignmentPage:
        """Return one summary page. Reuse next_pair and filters for the next page."""
        query = QuotaAssignmentsQuery(
            cluster_name=tuple(cluster_names),
            org_name=tuple(org_names),
            next_cluster_name=next_pair.cluster_name if next_pair else None,
            next_org_name=next_pair.org_name if next_pair else None,
            page_size=page_size,
        )
        params = query.to_query_params()
        async with self._request_with_error_details(
            "GET", "quota_profile_assignments", params=params
        ) as resp:
            return QuotaAssignmentPage.model_validate(await resp.json(), extra="ignore")

    async def list_cluster_quota_runtime(
        self,
        cluster_name: str,
        *,
        next_org_name: str | None = None,
        page_size: int = 100,
    ) -> QuotaRuntimePage:
        """Read one cluster-authorized page, including unassigned memberships."""
        self._validate_path_segment(cluster_name, field_name="Cluster name")
        query = QuotaRuntimeQuery(next_org_name=next_org_name, page_size=page_size)
        async with self._request_with_error_details(
            "GET",
            f"clusters/{cluster_name}/quota_profiles/runtime",
            params=query.model_dump(exclude_none=True),
        ) as resp:
            return QuotaRuntimePage.model_validate(await resp.json(), extra="ignore")

    async def get_org_quota_runtime(
        self, cluster_name: str, org_name: str
    ) -> QuotaRuntimeView:
        """Read runtime policy as an organization manager/admin or system reader."""
        async with self._request_with_error_details(
            "GET", self._quota_schedule_path(cluster_name, org_name) + "/runtime"
        ) as resp:
            return QuotaRuntimeView.model_validate(await resp.json(), extra="ignore")

    async def get_org_quota_schedule(
        self, cluster_name: str, org_name: str
    ) -> QuotaScheduleView:
        async with self._request_with_error_details(
            "GET",
            self._quota_schedule_path(cluster_name, org_name),
        ) as resp:
            return QuotaScheduleView.model_validate(await resp.json(), extra="ignore")

    async def replace_org_quota_schedule(
        self, cluster_name: str, org_name: str, request: ReplaceQuotaScheduleRequest
    ) -> QuotaScheduleView:
        async with self._request_with_error_details(
            "PUT",
            self._quota_schedule_path(cluster_name, org_name),
            json=request.model_dump(mode="json"),
        ) as resp:
            return QuotaScheduleView.model_validate(await resp.json(), extra="ignore")

    async def get_cluster_quota_default_audit(
        self, cluster_name: str, *, after_id: int = 0, limit: int = 100
    ) -> list[QuotaPolicyAudit]:
        """Return one audit page. Pass the last ID as after_id for the next page."""
        query = QuotaAuditQuery(after_id=after_id, limit=limit)
        async with self._request_with_error_details(
            "GET",
            self._quota_default_path(cluster_name) + "/audit",
            params={"after_id": query.after_id, "limit": query.limit},
        ) as resp:
            return _QUOTA_POLICY_AUDIT_ADAPTER.validate_python(
                await resp.json(), extra="ignore"
            )

    async def get_org_quota_schedule_audit(
        self, cluster_name: str, org_name: str, *, after_id: int = 0, limit: int = 100
    ) -> list[QuotaPolicyAudit]:
        """Return one audit page. Pass the last ID as after_id for the next page."""
        query = QuotaAuditQuery(after_id=after_id, limit=limit)
        async with self._request_with_error_details(
            "GET",
            self._quota_schedule_path(cluster_name, org_name) + "/audit",
            params={"after_id": query.after_id, "limit": query.limit},
        ) as resp:
            return _QUOTA_POLICY_AUDIT_ADAPTER.validate_python(
                await resp.json(), extra="ignore"
            )

    @staticmethod
    def _quota_default_path(cluster_name: str) -> str:
        AdminClientBase._validate_path_segment(cluster_name)
        return f"clusters/{cluster_name}/quota_profile_default"

    @staticmethod
    def _quota_schedule_path(cluster_name: str, org_name: str) -> str:
        AdminClientBase._validate_path_segment(cluster_name)
        AdminClientBase._validate_path_segment(org_name)
        return f"clusters/{cluster_name}/orgs/{org_name}/quota_profiles"

    @staticmethod
    def _validate_path_segment(name: str, *, field_name: str = "Name") -> None:
        if name in {".", ".."} or not re.fullmatch(r"[A-Za-z0-9._~-]+", name):
            msg = f"{field_name} must be a single URL-safe path segment."
            raise ValueError(msg)

    @staticmethod
    def _cluster_skus_path(cluster_name: str) -> str:
        AdminClientBase._validate_path_segment(cluster_name, field_name="Cluster name")
        return f"clusters/{cluster_name}/skus"

    async def list_cluster_skus(self, cluster_name: str) -> list[ClusterSKU]:
        async with self._request_with_error_details(
            "GET", self._cluster_skus_path(cluster_name)
        ) as resp:
            return _CLUSTER_SKUS_ADAPTER.validate_python(
                await resp.json(), extra="ignore"
            )

    async def get_cluster_sku(self, cluster_name: str, sku_id: UUID) -> ClusterSKU:
        async with self._request_with_error_details(
            "GET",
            f"{self._cluster_skus_path(cluster_name)}/{UUID(str(sku_id))}",
        ) as resp:
            return ClusterSKU.model_validate(await resp.json(), extra="ignore")

    async def create_cluster_sku(
        self, cluster_name: str, definition: SKUDefinition
    ) -> ClusterSKU:
        async with self._request_with_error_details(
            "POST",
            self._cluster_skus_path(cluster_name),
            json=_SKU_DEFINITION_ADAPTER.dump_python(definition, mode="json"),
        ) as resp:
            return ClusterSKU.model_validate(await resp.json(), extra="ignore")

    async def update_cluster_sku(
        self, cluster_name: str, sku_id: UUID, definition: SKUDefinition
    ) -> ClusterSKU:
        async with self._request_with_error_details(
            "PUT",
            f"{self._cluster_skus_path(cluster_name)}/{UUID(str(sku_id))}",
            json=_SKU_DEFINITION_ADAPTER.dump_python(definition, mode="json"),
        ) as resp:
            return ClusterSKU.model_validate(await resp.json(), extra="ignore")

    async def delete_cluster_sku(self, cluster_name: str, sku_id: UUID) -> None:
        async with self._request_with_error_details(
            "DELETE",
            f"{self._cluster_skus_path(cluster_name)}/{UUID(str(sku_id))}",
        ):
            pass

    async def list_quota_profiles(self) -> list[QuotaProfileView]:
        async with self._request_with_error_details("GET", "quota_profiles") as resp:
            return _QUOTA_PROFILES_ADAPTER.validate_python(
                await resp.json(), extra="ignore"
            )

    async def get_quota_profile(self, profile_id: UUID) -> QuotaProfileView:
        async with self._request_with_error_details(
            "GET", f"quota_profiles/{UUID(str(profile_id))}"
        ) as resp:
            return QuotaProfileView.model_validate(await resp.json(), extra="ignore")

    async def create_quota_profile(
        self, definition: ProfileDefinition
    ) -> QuotaProfileView:
        async with self._request_with_error_details(
            "POST",
            "quota_profiles",
            json=_PROFILE_DEFINITION_ADAPTER.dump_python(
                definition, mode="json", exclude_none=True
            ),
        ) as resp:
            return QuotaProfileView.model_validate(await resp.json(), extra="ignore")

    async def update_quota_profile(
        self, profile_id: UUID, definition: ProfileDefinition
    ) -> QuotaProfileView:
        async with self._request_with_error_details(
            "PUT",
            f"quota_profiles/{UUID(str(profile_id))}",
            json=_PROFILE_DEFINITION_ADAPTER.dump_python(
                definition, mode="json", exclude_none=True
            ),
        ) as resp:
            return QuotaProfileView.model_validate(await resp.json(), extra="ignore")

    async def delete_quota_profile(self, profile_id: UUID) -> None:
        async with self._request_with_error_details(
            "DELETE", f"quota_profiles/{UUID(str(profile_id))}"
        ):
            pass

    async def duplicate_quota_profile(
        self, profile_id: UUID, *, name: str | None = None
    ) -> QuotaProfileView:
        async with self._request_with_error_details(
            "POST",
            f"quota_profiles/{UUID(str(profile_id))}/duplicate",
            json={"name": name} if name is not None else {},
        ) as resp:
            return QuotaProfileView.model_validate(await resp.json(), extra="ignore")

    async def confirm_quota_profile(self, profile_id: UUID) -> QuotaProfileView:
        async with self._request_with_error_details(
            "POST", f"quota_profiles/{UUID(str(profile_id))}/confirm"
        ) as resp:
            return QuotaProfileView.model_validate(await resp.json(), extra="ignore")

    async def get_quota_profile_audit(
        self, profile_id: UUID
    ) -> list[QuotaProfileAudit]:
        async with self._request_with_error_details(
            "GET", f"quota_profiles/{UUID(str(profile_id))}/audit"
        ) as resp:
            return _QUOTA_PROFILE_AUDIT_ADAPTER.validate_python(
                await resp.json(), extra="ignore"
            )

    @asynccontextmanager
    async def _request_with_error_details(
        self,
        method: str,
        path: str,
        *,
        json: dict[str, Any] | None = None,
        params: Query | None = None,
    ) -> AsyncIterator[aiohttp.ClientResponse]:
        async with self._request(
            method, path, json=json, params=params, raise_for_status=False
        ) as resp:
            await _raise_for_status(resp)
            yield resp

    @abc.abstractmethod
    def _request(
        self,
        method: str,
        path: str,
        *,
        json: dict[str, Any] | list[dict[str, Any]] | None = None,
        params: Query | None = None,
        headers: CIMultiDict[str] | None = None,
        raise_for_status: bool = True,
    ) -> AbstractAsyncContextManager[aiohttp.ClientResponse]:
        pass

    def _parse_user_payload(self, payload: dict[str, Any]) -> User:
        created_at = payload.get("created_at")
        return User(
            name=payload["name"],
            email=payload["email"],
            first_name=payload.get("first_name"),
            last_name=payload.get("last_name"),
            created_at=datetime.fromisoformat(created_at) if created_at else None,
        )

    def _parse_user_info_payload(self, payload: dict[str, Any]) -> UserInfo:
        created_at = payload.get("created_at")
        return UserInfo(
            email=payload["email"],
            first_name=payload.get("first_name"),
            last_name=payload.get("last_name"),
            created_at=datetime.fromisoformat(created_at) if created_at else None,
        )

    def _parse_user_org_payload(
        self, payload: dict[str, Any], user_name: str
    ) -> OrgUser:
        return OrgUser(
            user_name=user_name,
            role=OrgUserRoleType(payload["role"]),
            org_name=payload["org_name"],
            balance=self._parse_balance(payload.get("balance")),
        )

    def _parse_user_cluster_payload(
        self, payload: dict[str, Any], user_name: str
    ) -> ClusterUser:
        return ClusterUser(
            user_name=user_name,
            role=ClusterUserRoleType(payload["role"]),
            quota=self._parse_quota(payload.get("quota")),
            balance=self._parse_balance(payload.get("balance")),
            org_name=payload.get("org_name"),
            cluster_name=payload["cluster_name"],
        )

    def _parse_user_project_payload(
        self, payload: dict[str, Any], user_name: str
    ) -> ProjectUser:
        return ProjectUser(
            user_name=user_name,
            role=ProjectUserRoleType(payload["role"]),
            project_name=payload["project_name"],
            cluster_name=payload["cluster_name"],
            org_name=payload.get("org_name"),
        )

    async def list_users(self) -> list[User]:
        async with self._request("GET", "users") as resp:
            resp.raise_for_status()
            users_raw = await resp.json()
            return [self._parse_user_payload(raw_user) for raw_user in users_raw]

    @overload
    async def get_user(self, name: str) -> User: ...

    @overload
    async def get_user(self, name: str, *, headers: CIMultiDict[str]) -> User: ...

    @overload
    async def get_user(
        self, name: str, *, include_clusters: Literal[True]
    ) -> tuple[User, list[ClusterUser]]: ...

    @overload
    async def get_user(
        self, name: str, *, include_projects: Literal[True]
    ) -> tuple[User, list[ProjectUser]]: ...

    @overload
    async def get_user(
        self,
        name: str,
        *,
        include_clusters: Literal[True],
        include_projects: Literal[True],
    ) -> tuple[User, list[ClusterUser], list[ProjectUser]]: ...

    @overload
    async def get_user(
        self,
        name: str,
        *,
        include_orgs: Literal[True],
        include_clusters: bool = False,
        include_projects: bool = False,
    ) -> GetUserResponse: ...

    async def get_user(
        self,
        name: str,
        *,
        headers: CIMultiDict[str] | None = None,
        include_orgs: bool = False,
        include_clusters: bool = False,
        include_projects: bool = False,
    ) -> GetUserRet:
        params = []
        if include_orgs:
            params.append(("include", "orgs"))
        if include_clusters:
            params.append(("include", "clusters"))
        if include_projects:
            params.append(("include", "projects"))
        async with self._request(
            "GET", f"users/{name}", params=params, headers=headers
        ) as resp:
            resp.raise_for_status()
            payload = await resp.json()
            user = self._parse_user_payload(payload)
            orgs: list[OrgUser] | None = None
            clusters: list[ClusterUser] | None = None
            projects: list[ProjectUser] | None = None
            if include_orgs:
                orgs = [
                    self._parse_user_org_payload(org_user_raw, user.name)
                    for org_user_raw in payload["orgs"]
                ]
            if include_clusters:
                clusters = [
                    self._parse_user_cluster_payload(user_cluster_raw, user.name)
                    for user_cluster_raw in payload["clusters"]
                ]
            if include_projects:
                projects = [
                    self._parse_user_project_payload(user_cluster_raw, user.name)
                    for user_cluster_raw in payload["projects"]
                ]
            if include_orgs:
                return GetUserResponse(
                    user=user,
                    orgs=orgs or [],
                    clusters=clusters or [],
                    projects=projects or [],
                )
            if clusters is not None and projects is not None:
                return user, clusters, projects
            if projects is not None:
                return user, projects
            if clusters is not None:
                return user, clusters
            return user

    async def get_user_with_clusters(self, name: str) -> tuple[User, list[ClusterUser]]:
        async with self._request(
            "GET", f"users/{name}", params={"include": "clusters"}
        ) as resp:
            resp.raise_for_status()
            payload = await resp.json()
            user = self._parse_user_payload(payload)
            clusters = [
                self._parse_user_cluster_payload(user_cluster_raw, user.name)
                for user_cluster_raw in payload["clusters"]
            ]
        return user, clusters

    async def create_user(
        self,
        name: str,
        email: str,
        first_name: str | None = None,
        last_name: str | None = None,
        skip_auto_add_to_clusters: bool = False,
    ) -> User:
        payload = {
            "name": name,
            "email": email,
            "first_name": first_name,
            "last_name": last_name,
        }
        async with self._request(
            "POST",
            "users",
            json=payload,
            params={
                "skip_auto_add_to_clusters": _to_query_bool(skip_auto_add_to_clusters)
            },
        ) as resp:
            resp.raise_for_status()
            raw_user = await resp.json()
            return self._parse_user_payload(raw_user)

    async def update_user(
        self,
        user: User,
    ) -> None:
        payload = {
            "name": user.name,
            "email": user.email,
            "first_name": user.first_name,
            "last_name": user.last_name,
            "created_at": user.created_at.isoformat() if user.created_at else None,
        }
        async with self._request("PUT", f"users/{user.name}", json=payload) as resp:
            resp.raise_for_status()

    def _parse_cluster_payload(self, payload: dict[str, Any]) -> Cluster:
        return Cluster(
            name=payload["name"],
            default_credits=(
                Decimal(payload["default_credits"])
                if payload.get("default_credits")
                else None
            ),
            default_quota=self._parse_quota(payload.get("default_quota")),
            default_role=ClusterUserRoleType(payload["default_role"]),
            maintenance=payload["maintenance"],
        )

    async def list_clusters(self) -> list[Cluster]:
        async with self._request("GET", "clusters") as resp:
            resp.raise_for_status()
            clusters_raw = await resp.json()
            return [self._parse_cluster_payload(raw_user) for raw_user in clusters_raw]

    async def get_cluster(self, name: str) -> Cluster:
        async with self._request("GET", f"clusters/{name}") as resp:
            resp.raise_for_status()
            raw_cluster = await resp.json()
            return self._parse_cluster_payload(raw_cluster)

    async def create_cluster(
        self,
        name: str,
        headers: CIMultiDict[str] | None = None,
        default_credits: Decimal | None = None,
        default_quota: Quota = _EMPTY_QUOTA,
        default_role: ClusterUserRoleType = ClusterUserRoleType.USER,
        maintenance: bool = False,
    ) -> Cluster:
        payload: dict[str, Any] = {
            "name": name,
            "default_quota": {},
            "default_role": str(default_role),
            "maintenance": maintenance,
        }
        if default_credits:
            payload["default_credits"] = str(default_credits)
        if default_quota.total_running_jobs:
            payload["default_quota"]["total_running_jobs"] = str(
                default_quota.total_running_jobs
            )

        async with self._request(
            "POST", "clusters", json=payload, headers=headers
        ) as resp:
            resp.raise_for_status()
            raw_cluster = await resp.json()
            return self._parse_cluster_payload(raw_cluster)

    async def ping(self) -> None:
        path = "ping"
        async with self._request("GET", path) as resp:
            txt = await resp.text()
            assert txt == "Pong"

    async def verify_token(self, name: str, headers: CIMultiDict[str]) -> None:
        path = f"{self._get_user_path(name)}/token/verify"
        async with self._request("POST", path, headers=headers) as resp:
            resp.raise_for_status()
            data = await resp.json()
            assert data["verified"], data

    async def get_user_token(
        self, name: str, payload: dict[str, Any], token: str | None = None
    ) -> str:
        headers = self.generate_auth_headers(token)
        path = f"{self._get_user_path(name)}/token"
        async with self._request("POST", path, headers=headers, json=payload) as resp:
            resp.raise_for_status()
            data = await resp.json()
            access_token = data.get("access_token")
            assert isinstance(access_token, str)
            return access_token

    def _get_user_path(self, name: str) -> str:
        name = name.replace("/", ":")
        return f"users/{name}"

    async def get_user_permissions(self, name: str) -> list[Permission]:
        path = f"{self._get_user_path(name)}/permissions"
        async with self._request("GET", path, raise_for_status=False) as resp:
            if resp.status != 200:
                await _raise_for_status(resp)
                msg = "Unexpected permission listing status"
                raise InvalidPermissionResponse(msg)
            return await _read_permission_response(resp, "permissions")

    async def get_missing_user_permissions(
        self, name: str, permissions: Sequence[Permission]
    ) -> Sequence[Permission]:
        """Return the requested permissions that the user lacks."""
        return await self.get_missing_permissions(
            name, payload=[permission.to_payload() for permission in permissions]
        )

    async def get_missing_required_permissions(
        self, name: str, permissions: Sequence[Permission | Sequence[Permission]]
    ) -> Sequence[Permission]:
        """Return the permissions that belong to unsatisfied requirements.

        The user must satisfy every top-level entry. Any permission can satisfy
        an alternative group. Empty alternative groups raise ValueError.
        """
        flat_permissions = _flatten_permission_requirements(permissions)
        missing = await self.get_missing_user_permissions(name, flat_permissions)
        if not missing:
            return missing
        missing_set = set(missing)
        required: set[Permission] = set()
        for permission in permissions:
            if isinstance(permission, Permission):
                required.add(permission)
            elif missing_set.issuperset(permission):
                required.update(permission)
        return [permission for permission in missing if permission in required]

    async def get_missing_permissions(
        self, name: str, payload: list[dict[str, Any]]
    ) -> Sequence[Permission]:
        path = f"{self._get_user_path(name)}/permissions/check"
        async with self._request(
            "POST", path, json=payload, raise_for_status=False
        ) as resp:
            evaluated = resp.headers.get("X-Apolo-Permissions-Evaluated") == "true"
            if resp.status != 200 and not (resp.status == 403 and evaluated):
                await _raise_for_status(resp)
                msg = "Unexpected permission check status"
                raise InvalidPermissionResponse(msg)
            missing = set(await _read_permission_response(resp, "missing"))
            requested = [Permission.from_payload(p) for p in payload]
            keyed = {
                permission: _permission_check_key(permission)
                for permission in requested
            }
            if bool(missing) != (resp.status == 403) or not missing <= set(
                keyed.values()
            ):
                msg = "Invalid missing permissions"
                raise InvalidPermissionResponse(msg)
            return [permission for permission, key in keyed.items() if key in missing]

    async def add_user(self, payload: dict[str, Any]) -> User:
        path = "users"
        async with self._request("POST", path, json=payload) as resp:
            await _raise_for_status(resp)
            return self._parse_user_payload(await resp.json())

    async def update_cluster(
        self,
        cluster: Cluster,
    ) -> None:
        payload: dict[str, Any] = {
            "name": cluster.name,
            "maintenance": cluster.maintenance,
            "default_role": str(cluster.default_role),
        }
        if cluster.default_credits:
            payload["default_credits"] = str(cluster.default_credits)
        if cluster.default_quota.total_running_jobs:
            payload["default_quota"] = {
                "total_running_jobs": str(cluster.default_quota.total_running_jobs)
            }
        async with self._request(
            "PUT", f"clusters/{cluster.name}", json=payload
        ) as resp:
            resp.raise_for_status()

    async def delete_cluster(self, name: str) -> Cluster:
        async with self._request("DELETE", f"clusters/{name}") as resp:
            resp.raise_for_status()
            raw_cluster = await resp.json()
            return self._parse_cluster_payload(raw_cluster)

    def _parse_quota(self, payload: dict[str, Any] | None) -> Quota:
        if payload is None:
            return _EMPTY_QUOTA
        return Quota(total_running_jobs=payload.get("total_running_jobs"))

    @staticmethod
    def _parse_balance(payload: dict[str, Any] | None) -> Balance:
        if payload is None:
            return _EMPTY_BALANCE
        return Balance(
            spent_credits=Decimal(payload["spent_credits"]),
            credits=Decimal(payload["credits"]) if payload.get("credits") else None,
        )

    @staticmethod
    def _parse_notification_intervals(
        payload: dict[str, Any] | None,
    ) -> OrgNotificationIntervals | None:
        if payload is None:
            return None
        return OrgNotificationIntervals(**payload)

    @staticmethod
    def generate_auth_headers(token: str | None = None) -> CIMultiDict[str]:
        headers: CIMultiDict[str] = CIMultiDict()
        if token:
            headers[AUTHORIZATION] = BearerAuth(token).encode()
        return headers

    def _parse_cluster_user(
        self, cluster_name: str, payload: dict[str, Any]
    ) -> ClusterUser | ClusterUserWithInfo:
        role = ClusterUserRoleType(payload["role"]) if "role" in payload else None
        cluster_user = ClusterUser(
            user_name=payload["user_name"],
            role=role,
            quota=self._parse_quota(payload.get("quota")),
            balance=self._parse_balance(payload.get("balance")),
            org_name=payload.get("org_name"),
            cluster_name=cluster_name,
        )
        if "user_info" in payload:
            user_info = self._parse_user_info_payload(payload["user_info"])
            cluster_user = cluster_user.add_info(user_info)
        return cluster_user

    @overload
    async def list_cluster_users(
        self,
        cluster_name: str,
        with_user_info: Literal[True],
        org_name: str | None = None,
    ) -> list[ClusterUserWithInfo]: ...

    @overload
    async def list_cluster_users(
        self,
        cluster_name: str,
        with_user_info: Literal[False] = ...,
        org_name: str | None = None,
    ) -> list[ClusterUser]: ...

    async def list_cluster_users(
        self,
        cluster_name: str,
        with_user_info: bool = False,
        org_name: str | None = None,
    ) -> list[ClusterUser] | list[ClusterUserWithInfo]:
        if org_name:
            url = f"clusters/{cluster_name}/orgs/{org_name}/users"
        else:
            url = f"clusters/{cluster_name}/users"
        async with self._request(
            "GET", url, params={"with_user_info": _to_query_bool(with_user_info)}
        ) as resp:
            resp.raise_for_status()
            clusters_raw = await resp.json()
            return [
                self._parse_cluster_user(cluster_name, raw_user)
                for raw_user in clusters_raw
            ]

    @overload
    async def get_cluster_user(
        self,
        cluster_name: str,
        user_name: str,
        with_user_info: Literal[True] = ...,
        org_name: str | None = None,
    ) -> ClusterUserWithInfo: ...

    @overload
    async def get_cluster_user(
        self,
        cluster_name: str,
        user_name: str,
        with_user_info: Literal[False] = ...,
        org_name: str | None = None,
    ) -> ClusterUser: ...

    async def get_cluster_user(
        self,
        cluster_name: str,
        user_name: str,
        with_user_info: bool = False,
        org_name: str | None = None,
    ) -> ClusterUser | ClusterUserWithInfo:
        if org_name:
            url = f"clusters/{cluster_name}/orgs/{org_name}/users/{user_name}"
        else:
            url = f"clusters/{cluster_name}/users/{user_name}"
        async with self._request(
            "GET", url, params={"with_user_info": _to_query_bool(with_user_info)}
        ) as resp:
            resp.raise_for_status()
            raw_user = await resp.json()
            return self._parse_cluster_user(cluster_name, raw_user)

    def _quota_to_payload(self, quota: Quota) -> dict[str, Any]:
        res = {}
        if quota.total_running_jobs is not None:
            res["total_running_jobs"] = quota.total_running_jobs
        return res

    def _balance_to_payload(self, balance: Balance) -> dict[str, Any]:
        res = {}
        if balance.credits is not None:
            res["credits"] = str(balance.credits)
        if balance.spent_credits is not None:
            res["spent_credits"] = str(balance.spent_credits)
        return res

    @overload
    async def create_cluster_user(
        self,
        cluster_name: str,
        user_name: str,
        role: ClusterUserRoleType,
        *,
        with_user_info: Literal[True],
        quota: Quota | None = None,
        balance: Balance | None = None,
        org_name: str | None = None,
    ) -> ClusterUserWithInfo: ...

    @overload
    async def create_cluster_user(
        self,
        cluster_name: str,
        user_name: str,
        role: ClusterUserRoleType,
        *,
        with_user_info: Literal[False] = ...,
        quota: Quota | None = None,
        balance: Balance | None = None,
        org_name: str | None = None,
    ) -> ClusterUser: ...

    async def create_cluster_user(
        self,
        cluster_name: str,
        user_name: str,
        role: ClusterUserRoleType,
        *,
        quota: Quota | None = None,
        balance: Balance | None = None,
        with_user_info: bool = False,
        org_name: str | None = None,
    ) -> ClusterUser | ClusterUserWithInfo:
        payload: dict[str, Any] = {"user_name": user_name, "role": role.value}
        if org_name:
            payload["org_name"] = org_name
        if quota:
            payload["quota"] = self._quota_to_payload(quota)

        async with self._request(
            "POST",
            f"clusters/{cluster_name}/users",
            json=payload,
            params={"with_user_info": _to_query_bool(with_user_info)},
        ) as resp:
            resp.raise_for_status()
            raw_user = await resp.json()
            return self._parse_cluster_user(cluster_name, raw_user)

    @overload
    async def update_cluster_user(
        self, cluster_user: ClusterUser, with_user_info: Literal[True]
    ) -> ClusterUserWithInfo: ...

    @overload
    async def update_cluster_user(
        self, cluster_user: ClusterUser, with_user_info: Literal[False] = ...
    ) -> ClusterUser: ...

    async def update_cluster_user(
        self, cluster_user: ClusterUser, with_user_info: bool = False
    ) -> ClusterUser | ClusterUserWithInfo:
        assert cluster_user.role
        payload: dict[str, Any] = {
            "user_name": cluster_user.user_name,
            "role": cluster_user.role.value,
            "quota": {},
        }
        if cluster_user.org_name:
            payload["org_name"] = cluster_user.org_name
        if cluster_user.quota.total_running_jobs is not None:
            payload["quota"]["total_running_jobs"] = (
                cluster_user.quota.total_running_jobs
            )
        if cluster_user.org_name:
            url = (
                f"clusters/{cluster_user.cluster_name}/orgs/"
                f"{cluster_user.org_name}/users/{cluster_user.user_name}"
            )
        else:
            url = f"clusters/{cluster_user.cluster_name}/users/{cluster_user.user_name}"

        async with self._request(
            "PUT",
            url,
            json=payload,
            params={"with_user_info": _to_query_bool(with_user_info)},
        ) as resp:
            resp.raise_for_status()
            raw_user = await resp.json()
            return self._parse_cluster_user(cluster_user.cluster_name, raw_user)

    async def delete_cluster_user(
        self, cluster_name: str, user_name: str, org_name: str | None = None
    ) -> None:
        if org_name:
            url = f"clusters/{cluster_name}/orgs/{org_name}/users/{user_name}"
        else:
            url = f"clusters/{cluster_name}/users/{user_name}"
        async with self._request("DELETE", url) as resp:
            resp.raise_for_status()

    @overload
    async def update_cluster_user_quota(
        self,
        cluster_name: str,
        user_name: str,
        quota: Quota,
        *,
        with_user_info: Literal[True],
        idempotency_key: str | None = None,
        org_name: str | None = None,
    ) -> ClusterUserWithInfo: ...

    @overload
    async def update_cluster_user_quota(
        self,
        cluster_name: str,
        user_name: str,
        quota: Quota,
        *,
        with_user_info: Literal[False] = ...,
        idempotency_key: str | None = None,
        org_name: str | None = None,
    ) -> ClusterUser: ...

    async def update_cluster_user_quota(
        self,
        cluster_name: str,
        user_name: str,
        quota: Quota,
        *,
        with_user_info: bool = False,
        idempotency_key: str | None = None,
        org_name: str | None = None,
    ) -> ClusterUser | ClusterUserWithInfo:
        payload = {"quota": {"total_running_jobs": quota.total_running_jobs}}
        params = {
            "with_user_info": _to_query_bool(with_user_info),
        }
        if payload["quota"]["total_running_jobs"] is None:
            # Server do not support None in payload
            payload["quota"].pop("total_running_jobs")
        if idempotency_key:
            params["idempotency_key"] = idempotency_key
        if org_name:
            url = f"clusters/{cluster_name}/orgs/{org_name}/users/{user_name}/quota"
        else:
            url = f"clusters/{cluster_name}/users/{user_name}/quota"
        async with self._request("PATCH", url, json=payload, params=params) as resp:
            resp.raise_for_status()
            raw_user = await resp.json()
            return self._parse_cluster_user(cluster_name, raw_user)

    @overload
    async def update_cluster_user_quota_by_delta(
        self,
        cluster_name: str,
        user_name: str,
        delta: Quota,
        *,
        with_user_info: Literal[True],
        idempotency_key: str | None = None,
        org_name: str | None = None,
    ) -> ClusterUserWithInfo: ...

    @overload
    async def update_cluster_user_quota_by_delta(
        self,
        cluster_name: str,
        user_name: str,
        delta: Quota,
        *,
        with_user_info: Literal[False] = ...,
        idempotency_key: str | None = None,
        org_name: str | None = None,
    ) -> ClusterUser: ...

    async def update_cluster_user_quota_by_delta(
        self,
        cluster_name: str,
        user_name: str,
        delta: Quota,
        *,
        with_user_info: bool = False,
        idempotency_key: str | None = None,
        org_name: str | None = None,
    ) -> ClusterUser | ClusterUserWithInfo:
        payload = {"additional_quota": {"total_running_jobs": delta.total_running_jobs}}
        params = {
            "with_user_info": _to_query_bool(with_user_info),
        }
        if idempotency_key:
            params["idempotency_key"] = idempotency_key
        if org_name:
            url = f"clusters/{cluster_name}/orgs/{org_name}/users/{user_name}/quota"
        else:
            url = f"clusters/{cluster_name}/users/{user_name}/quota"
        async with self._request("PATCH", url, json=payload, params=params) as resp:
            resp.raise_for_status()
            raw_user = await resp.json()
            return self._parse_cluster_user(cluster_name, raw_user)

    async def charge_org_cluster(
        self,
        cluster_name: str,
        org_name: str,
        amount: Decimal,
        *,
        idempotency_key: str | None = None,
    ) -> OrgCluster:
        payload = {"spending": str(amount)}
        params = {}
        if idempotency_key:
            params["idempotency_key"] = idempotency_key
        url = f"clusters/{cluster_name}/orgs/{org_name}/spending"
        async with self._request("POST", url, json=payload, params=params) as resp:
            resp.raise_for_status()
            raw_user = await resp.json()
            return self._parse_org_cluster(cluster_name, raw_user)

    def _parse_org_cluster(
        self, cluster_name: str, payload: dict[str, Any]
    ) -> OrgCluster:
        return OrgCluster(
            cluster_name=cluster_name,
            org_name=payload["org_name"],
            balance=self._parse_balance(payload.get("balance")),
            quota=self._parse_quota(payload.get("quota")),
            default_credits=(
                Decimal(payload["default_credits"])
                if payload.get("default_credits")
                else None
            ),
            default_quota=self._parse_quota(payload.get("default_quota")),
            default_role=ClusterUserRoleType(payload["default_role"]),
            storage_size=payload.get("storage_size"),
            maintenance=payload["maintenance"],
        )

    async def create_org_cluster(
        self,
        cluster_name: str,
        org_name: str,
        quota: Quota = _EMPTY_QUOTA,
        balance: Balance = _EMPTY_BALANCE,
        default_quota: Quota = _EMPTY_QUOTA,
        default_credits: Decimal | None = None,
        default_role: ClusterUserRoleType = ClusterUserRoleType.USER,
        storage_size: int | None = None,
        maintenance: bool = False,
    ) -> OrgCluster:
        payload: dict[str, Any] = {
            "org_name": org_name,
            "quota": {},
            "balance": {},
            "default_quota": {},
            "default_role": str(default_role),
            "maintenance": maintenance,
        }
        if quota.total_running_jobs is not None:
            payload["quota"]["total_running_jobs"] = quota.total_running_jobs
        if balance.credits is not None:
            payload["balance"]["credits"] = str(balance.credits)
        if balance.spent_credits is not None:
            payload["balance"]["spent_credits"] = str(balance.spent_credits)
        if default_credits:
            payload["default_credits"] = str(default_credits)
        if default_quota.total_running_jobs is not None:
            payload["default_quota"]["total_running_jobs"] = (
                default_quota.total_running_jobs
            )
        if storage_size is not None:
            payload["storage_size"] = storage_size
        async with self._request(
            "POST", f"clusters/{cluster_name}/orgs", json=payload
        ) as resp:
            resp.raise_for_status()
            payload = await resp.json()
            return self._parse_org_cluster(cluster_name, payload)

    async def list_org_clusters(self, cluster_name: str) -> list[OrgCluster]:
        async with self._request("GET", f"clusters/{cluster_name}/orgs") as resp:
            resp.raise_for_status()
            raw_list = await resp.json()
            return [self._parse_org_cluster(cluster_name, entry) for entry in raw_list]

    async def get_org_cluster(
        self,
        cluster_name: str,
        org_name: str,
    ) -> OrgCluster:
        async with self._request(
            "GET", f"clusters/{cluster_name}/orgs/{org_name}"
        ) as resp:
            resp.raise_for_status()
            raw_data = await resp.json()
            return self._parse_org_cluster(cluster_name, raw_data)

    async def update_org_cluster(self, org_cluster: OrgCluster) -> None:
        payload: dict[str, Any] = {
            "org_name": org_cluster.org_name,
            "quota": {},
            "balance": {},
            "default_quota": {},
            "default_role": str(org_cluster.default_role),
            "maintenance": org_cluster.maintenance,
        }
        if org_cluster.quota.total_running_jobs is not None:
            payload["quota"]["total_running_jobs"] = (
                org_cluster.quota.total_running_jobs
            )
        if org_cluster.balance.credits is not None:
            payload["balance"]["credits"] = str(org_cluster.balance.credits)
        if org_cluster.balance.spent_credits is not None:
            payload["balance"]["spent_credits"] = str(org_cluster.balance.spent_credits)
        if org_cluster.default_credits:
            payload["default_credits"] = str(org_cluster.default_credits)
        if org_cluster.default_quota.total_running_jobs is not None:
            payload["default_quota"]["total_running_jobs"] = (
                org_cluster.default_quota.total_running_jobs
            )
        async with self._request(
            "PUT",
            f"clusters/{org_cluster.cluster_name}/orgs/{org_cluster.org_name}",
            json=payload,
        ) as resp:
            resp.raise_for_status()

    async def delete_org_cluster(
        self,
        cluster_name: str,
        org_name: str,
    ) -> None:
        async with self._request(
            "DELETE", f"clusters/{cluster_name}/orgs/{org_name}"
        ) as resp:
            resp.raise_for_status()

    async def update_org_cluster_defaults(
        self,
        cluster_name: str,
        org_name: str,
        default_quota: Quota = _EMPTY_QUOTA,
        default_credits: Decimal | None = None,
        default_role: ClusterUserRoleType = ClusterUserRoleType.USER,
    ) -> OrgCluster:
        payload: dict[str, Any] = {
            "quota": {},
            "default_role": str(default_role),
        }
        if default_credits:
            payload["credits"] = str(default_credits)
        if default_quota.total_running_jobs is not None:
            payload["quota"]["total_running_jobs"] = default_quota.total_running_jobs
        async with self._request(
            "PATCH", f"clusters/{cluster_name}/orgs/{org_name}/defaults", json=payload
        ) as resp:
            resp.raise_for_status()
            raw_org_cluster = await resp.json()
            return self._parse_org_cluster(cluster_name, raw_org_cluster)

    async def update_org_cluster_quota(
        self,
        cluster_name: str,
        org_name: str,
        quota: Quota,
        *,
        idempotency_key: str | None = None,
    ) -> OrgCluster:
        payload = {"quota": {"total_running_jobs": quota.total_running_jobs}}
        params = {}
        if payload["quota"]["total_running_jobs"] is None:
            # Server do not support None in payload
            payload["quota"].pop("total_running_jobs")
        if idempotency_key:
            params["idempotency_key"] = idempotency_key
        async with self._request(
            "PATCH",
            f"clusters/{cluster_name}/orgs/{org_name}/quota",
            json=payload,
            params=params,
        ) as resp:
            resp.raise_for_status()
            raw_org_cluster = await resp.json()
            return self._parse_org_cluster(cluster_name, raw_org_cluster)

    async def update_org_cluster_quota_by_delta(
        self,
        cluster_name: str,
        org_name: str,
        delta: Quota,
        *,
        idempotency_key: str | None = None,
    ) -> OrgCluster:
        payload = {"additional_quota": {"total_running_jobs": delta.total_running_jobs}}
        params = {}
        if idempotency_key:
            params["idempotency_key"] = idempotency_key
        async with self._request(
            "PATCH",
            f"clusters/{cluster_name}/orgs/{org_name}/quota",
            json=payload,
            params=params,
        ) as resp:
            resp.raise_for_status()
            raw_org_cluster = await resp.json()
            return self._parse_org_cluster(cluster_name, raw_org_cluster)

    async def update_org_cluster_balance(
        self,
        cluster_name: str,
        org_name: str,
        credits: Decimal | None,
        *,
        idempotency_key: str | None = None,
    ) -> OrgCluster:
        payload = {
            "credits": str(credits) if credits else None,
        }
        params = {}
        if idempotency_key:
            params["idempotency_key"] = idempotency_key
        async with self._request(
            "PATCH",
            f"clusters/{cluster_name}/orgs/{org_name}/balance",
            json=payload,
            params=params,
        ) as resp:
            resp.raise_for_status()
            raw_org_cluster = await resp.json()
            return self._parse_org_cluster(cluster_name, raw_org_cluster)

    async def update_org_cluster_balance_by_delta(
        self,
        cluster_name: str,
        org_name: str,
        delta: Decimal,
        *,
        idempotency_key: str | None = None,
    ) -> OrgCluster:
        payload = {"additional_credits": str(delta)}
        params = {}
        if idempotency_key:
            params["idempotency_key"] = idempotency_key
        async with self._request(
            "PATCH",
            f"clusters/{cluster_name}/orgs/{org_name}/balance",
            json=payload,
            params=params,
        ) as resp:
            resp.raise_for_status()
            raw_org_cluster = await resp.json()
            return self._parse_org_cluster(cluster_name, raw_org_cluster)

    def _parse_org_payload(self, payload: dict[str, Any]) -> Org:
        return Org(
            name=payload["name"],
            balance=self._parse_balance(payload.get("balance")),
            user_default_credits=(
                Decimal(payload["user_default_credits"])
                if payload.get("user_default_credits")
                else None
            ),
            notification_intervals=self._parse_notification_intervals(
                payload.get("notification_intervals")
            ),
        )

    async def list_orgs(self) -> list[Org]:
        async with self._request("GET", "orgs") as resp:
            resp.raise_for_status()
            orgs_raw = await resp.json()
            return [self._parse_org_payload(raw_user) for raw_user in orgs_raw]

    async def get_org(self, name: str) -> Org:
        async with self._request("GET", f"orgs/{name}") as resp:
            resp.raise_for_status()
            raw_org = await resp.json()
            return self._parse_org_payload(raw_org)

    async def create_org(
        self,
        name: str,
        skip_auto_add_to_clusters: bool = False,
        user_default_credits: Decimal | None = None,
        headers: CIMultiDict[str] | None = None,
    ) -> Org:
        payload = {
            "name": name,
        }
        if user_default_credits:
            payload["user_default_credits"] = str(user_default_credits)
        async with self._request(
            "POST",
            "orgs",
            json=payload,
            params={
                "skip_auto_add_to_clusters": _to_query_bool(skip_auto_add_to_clusters)
            },
            headers=headers,
        ) as resp:
            resp.raise_for_status()
            raw_org = await resp.json()
            return self._parse_org_payload(raw_org)

    async def delete_org(self, name: str) -> Org:
        async with self._request("DELETE", f"orgs/{name}") as resp:
            resp.raise_for_status()
            raw_org = await resp.json()
            return self._parse_org_payload(raw_org)

    async def charge_org(
        self,
        org_name: str,
        amount: Decimal,
        *,
        idempotency_key: str | None = None,
    ) -> Org:
        payload = {"spending": str(amount)}
        params = {}
        if idempotency_key:
            params["idempotency_key"] = idempotency_key
        url = f"orgs/{org_name}/spending"
        async with self._request("POST", url, json=payload, params=params) as resp:
            resp.raise_for_status()
            raw_org = await resp.json()
            return self._parse_org_payload(raw_org)

    async def update_org_balance(
        self,
        org_name: str,
        credits: Decimal | None,
        *,
        idempotency_key: str | None = None,
    ) -> Org:
        payload = {
            "credits": str(credits) if credits else None,
        }
        params = {}
        if idempotency_key:
            params["idempotency_key"] = idempotency_key
        async with self._request(
            "PATCH", f"orgs/{org_name}/balance", json=payload, params=params
        ) as resp:
            resp.raise_for_status()
            raw_org = await resp.json()
            return self._parse_org_payload(raw_org)

    async def update_org_balance_by_delta(
        self,
        org_name: str,
        delta: Decimal,
        *,
        idempotency_key: str | None = None,
    ) -> Org:
        payload = {"additional_credits": str(delta)}
        params = {}
        if idempotency_key:
            params["idempotency_key"] = idempotency_key
        async with self._request(
            "PATCH", f"orgs/{org_name}/balance", json=payload, params=params
        ) as resp:
            resp.raise_for_status()
            raw_org = await resp.json()
            return self._parse_org_payload(raw_org)

    async def update_org(
        self,
        org_name: str,
        user_default_credits: Decimal | None,
        notification_intervals: OrgNotificationIntervals | None = None,
    ) -> Org:
        credits = (
            str(user_default_credits) if user_default_credits is not None else None
        )
        payload: dict[str, Any] = {
            "credits": credits,
        }
        if notification_intervals is not None:
            payload["notification_intervals"] = asdict(notification_intervals)

        async with self._request(
            "PATCH", f"orgs/{org_name}/defaults", json=payload
        ) as resp:
            resp.raise_for_status()
            raw_org = await resp.json()
            return self._parse_org_payload(raw_org)

    async def update_org_defaults(
        self,
        org_name: str,
        user_default_credits: Decimal | None,
        notification_intervals: OrgNotificationIntervals | None = None,
    ) -> Org:
        return await self.update_org(
            org_name=org_name,
            user_default_credits=user_default_credits,
            notification_intervals=notification_intervals,
        )

    #  org user

    def _parse_org_user(
        self, org_name: str, payload: dict[str, Any]
    ) -> OrgUser | OrgUserWithInfo:
        org_user = OrgUser(
            user_name=payload["user_name"],
            role=OrgUserRoleType(payload["role"]),
            org_name=org_name,
            balance=self._parse_balance(payload.get("balance")),
        )
        if "user_info" in payload:
            user_info = self._parse_user_info_payload(payload["user_info"])
            org_user = org_user.add_info(user_info)
        return org_user

    @overload
    async def list_org_users(
        self,
        org_name: str,
        with_user_info: Literal[True],
        roles: list[OrgUserRoleType] | None = None,
    ) -> list[OrgUserWithInfo]: ...

    @overload
    async def list_org_users(
        self,
        org_name: str,
        with_user_info: Literal[False] = ...,
        roles: list[OrgUserRoleType] | None = None,
    ) -> list[OrgUser]: ...

    async def list_org_users(
        self,
        org_name: str,
        with_user_info: bool = False,
        roles: list[OrgUserRoleType] | None = None,
    ) -> list[OrgUser] | list[OrgUserWithInfo]:
        params: dict[str, str | list[str]] = {
            "with_user_info": _to_query_bool(with_user_info)
        }
        if roles:
            params["roles"] = list({role.value for role in roles})

        async with self._request(
            "GET", f"orgs/{org_name}/users", params=params
        ) as resp:
            resp.raise_for_status()
            orgs_raw = await resp.json()
            return [self._parse_org_user(org_name, raw_user) for raw_user in orgs_raw]

    @overload
    async def get_org_user(
        self, org_name: str, user_name: str, with_user_info: Literal[True]
    ) -> OrgUserWithInfo: ...

    @overload
    async def get_org_user(
        self, org_name: str, user_name: str, with_user_info: Literal[False] = ...
    ) -> OrgUser: ...

    async def get_org_user(
        self, org_name: str, user_name: str, with_user_info: bool = False
    ) -> OrgUser | OrgUserWithInfo:
        async with self._request(
            "GET",
            f"orgs/{org_name}/users/{user_name}",
            params={"with_user_info": _to_query_bool(with_user_info)},
        ) as resp:
            resp.raise_for_status()
            raw_user = await resp.json()
            return self._parse_org_user(org_name, raw_user)

    @overload
    async def create_org_user(
        self,
        org_name: str,
        user_name: str,
        role: OrgUserRoleType,
        with_user_info: Literal[True],
        balance: Balance | None = None,
    ) -> OrgUserWithInfo: ...

    @overload
    async def create_org_user(
        self,
        org_name: str,
        user_name: str,
        role: OrgUserRoleType,
        with_user_info: Literal[False] = ...,
        balance: Balance | None = None,
    ) -> OrgUser: ...

    async def create_org_user(
        self,
        org_name: str,
        user_name: str,
        role: OrgUserRoleType,
        with_user_info: bool = False,
        balance: Balance | None = None,
    ) -> OrgUser | OrgUserWithInfo:
        payload: dict[str, Any] = {
            "user_name": user_name,
            "role": role.value,
        }
        if balance is not None:
            payload["balance"] = self._balance_to_payload(balance)

        async with self._request(
            "POST",
            f"orgs/{org_name}/users",
            json=payload,
            params={"with_user_info": _to_query_bool(with_user_info)},
        ) as resp:
            resp.raise_for_status()
            raw_user = await resp.json()
            return self._parse_org_user(org_name, raw_user)

    @overload
    async def update_org_user(
        self, org_user: OrgUser, with_user_info: Literal[True]
    ) -> OrgUserWithInfo: ...

    @overload
    async def update_org_user(
        self, org_user: OrgUser, with_user_info: Literal[False] = ...
    ) -> OrgUser: ...

    async def update_org_user(
        self, org_user: OrgUser, with_user_info: bool = False
    ) -> OrgUser | OrgUserWithInfo:
        payload: dict[str, Any] = {
            "user_name": org_user.user_name,
            "role": org_user.role.value,
            "balance": {},
        }
        if org_user.balance.credits is not None:
            payload["balance"]["credits"] = str(org_user.balance.credits)
        if org_user.balance.spent_credits is not None:
            payload["balance"]["spent_credits"] = str(org_user.balance.spent_credits)

        async with self._request(
            "PUT",
            f"orgs/{org_user.org_name}/users/{org_user.user_name}",
            json=payload,
            params={"with_user_info": _to_query_bool(with_user_info)},
        ) as resp:
            resp.raise_for_status()
            raw_user = await resp.json()
            return self._parse_org_user(org_user.org_name, raw_user)

    @overload
    async def update_org_user_balance(
        self,
        org_name: str,
        user_name: str,
        credits: Decimal | None,
        *,
        with_user_info: Literal[True],
        idempotency_key: str | None = None,
    ) -> OrgUserWithInfo: ...

    @overload
    async def update_org_user_balance(
        self,
        org_name: str,
        user_name: str,
        credits: Decimal | None,
        *,
        with_user_info: Literal[False] = ...,
        idempotency_key: str | None = None,
    ) -> OrgUser: ...

    async def update_org_user_balance(
        self,
        org_name: str,
        user_name: str,
        credits: Decimal | None,
        *,
        with_user_info: bool = False,
        idempotency_key: str | None = None,
    ) -> OrgUser | OrgUserWithInfo:
        payload = {
            "credits": str(credits) if credits else None,
        }
        params = {
            "with_user_info": _to_query_bool(with_user_info),
        }
        if idempotency_key:
            params["idempotency_key"] = idempotency_key

        url = f"orgs/{org_name}/users/{user_name}/balance"

        async with self._request("PATCH", url, json=payload, params=params) as resp:
            resp.raise_for_status()
            raw_user = await resp.json()
            return self._parse_org_user(org_name, raw_user)

    @overload
    async def update_org_user_balance_by_delta(
        self,
        org_name: str,
        user_name: str,
        delta: Decimal,
        *,
        with_user_info: Literal[True],
        idempotency_key: str | None = None,
    ) -> OrgUserWithInfo: ...

    @overload
    async def update_org_user_balance_by_delta(
        self,
        org_name: str,
        user_name: str,
        delta: Decimal,
        *,
        with_user_info: Literal[False] = ...,
        idempotency_key: str | None = None,
    ) -> OrgUser: ...

    async def update_org_user_balance_by_delta(
        self,
        org_name: str,
        user_name: str,
        delta: Decimal,
        *,
        with_user_info: bool = False,
        idempotency_key: str | None = None,
    ) -> OrgUser | OrgUserWithInfo:
        payload = {"additional_credits": str(delta)}
        params = {
            "with_user_info": _to_query_bool(with_user_info),
        }
        if idempotency_key:
            params["idempotency_key"] = idempotency_key
        url = f"orgs/{org_name}/users/{user_name}/balance"
        async with self._request("PATCH", url, json=payload, params=params) as resp:
            resp.raise_for_status()
            raw_user = await resp.json()
            return self._parse_org_user(org_name, raw_user)

    @overload
    async def charge_org_user(
        self,
        org_name: str,
        user_name: str,
        amount: Decimal,
        *,
        with_user_info: Literal[True],
        idempotency_key: str | None = None,
    ) -> OrgUserWithInfo: ...

    @overload
    async def charge_org_user(
        self,
        org_name: str,
        user_name: str,
        amount: Decimal,
        *,
        with_user_info: Literal[False] = ...,
        idempotency_key: str | None = None,
    ) -> OrgUser: ...

    async def charge_org_user(
        self,
        org_name: str,
        user_name: str,
        amount: Decimal,
        *,
        with_user_info: bool = False,
        idempotency_key: str | None = None,
    ) -> OrgUser | OrgUserWithInfo:
        payload = {"spending": str(amount)}
        params = {
            "with_user_info": _to_query_bool(with_user_info),
        }
        if idempotency_key:
            params["idempotency_key"] = idempotency_key
        url = f"orgs/{org_name}/users/{user_name}/spending"

        async with self._request("POST", url, json=payload, params=params) as resp:
            resp.raise_for_status()
            raw_user = await resp.json()
            return self._parse_org_user(org_name, raw_user)

    async def delete_org_user(self, org_name: str, user_name: str) -> None:
        async with self._request(
            "DELETE", f"orgs/{org_name}/users/{user_name}"
        ) as resp:
            resp.raise_for_status()

    # projects

    def _parse_project(self, payload: dict[str, Any]) -> Project:
        return Project(
            name=payload["name"],
            cluster_name=payload["cluster_name"],
            org_name=payload["org_name"],
            is_default=payload["is_default"],
            default_role=ProjectUserRoleType(payload["default_role"]),
            has_virtual_kube=payload.get("has_virtual_kube", False),
            is_virtual_kube_ready=payload.get("is_virtual_kube_ready", False),
        )

    async def create_project(
        self,
        name: str,
        cluster_name: str,
        org_name: str | None,
        is_default: bool = False,
        default_role: ProjectUserRoleType = ProjectUserRoleType.WRITER,
        has_virtual_kube: bool | None = None,
        headers: CIMultiDict[str] | None = None,
    ) -> Project:
        payload = {
            "name": name,
            "is_default": is_default,
            "default_role": default_role,
        }
        if has_virtual_kube is not None:
            payload["has_virtual_kube"] = has_virtual_kube

        if org_name:
            url = f"clusters/{cluster_name}/orgs/{org_name}/projects"
        else:
            url = f"clusters/{cluster_name}/projects"

        async with self._request("POST", url, json=payload, headers=headers) as resp:
            resp.raise_for_status()
            return self._parse_project(await resp.json())

    async def list_projects(
        self, cluster_name: str, org_name: str | None = None
    ) -> list[Project]:
        if org_name:
            url = f"clusters/{cluster_name}/orgs/{org_name}/projects"
        else:
            url = f"clusters/{cluster_name}/projects"

        async with self._request("GET", url) as resp:
            resp.raise_for_status()
            return [self._parse_project(it) for it in await resp.json()]

    async def get_project(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
    ) -> Project:
        if org_name:
            url = f"clusters/{cluster_name}/orgs/{org_name}/projects/{project_name}"
        else:
            url = f"clusters/{cluster_name}/projects/{project_name}"

        async with self._request("GET", url) as resp:
            resp.raise_for_status()
            return self._parse_project(await resp.json())

    async def update_project(self, project: Project) -> None:
        payload = {
            "is_default": project.is_default,
            "default_role": project.default_role,
        }

        if project.org_name:
            url = (
                f"clusters/{project.cluster_name}/orgs/{project.org_name}"
                f"/projects/{project.name}"
            )
        else:
            url = f"clusters/{project.cluster_name}/projects/{project.name}"

        async with self._request("PUT", url, json=payload) as resp:
            resp.raise_for_status()

    async def delete_project(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
    ) -> None:
        if org_name:
            url = f"clusters/{cluster_name}/orgs/{org_name}/projects/{project_name}"
        else:
            url = f"clusters/{cluster_name}/projects/{project_name}"

        async with self._request("DELETE", url) as resp:
            resp.raise_for_status()

    # Project users

    def _parse_project_user(
        self, payload: dict[str, Any]
    ) -> ProjectUser | ProjectUserWithInfo:
        project_user = ProjectUser(
            project_name=payload["project_name"],
            cluster_name=payload["cluster_name"],
            org_name=payload["org_name"],
            user_name=payload["user_name"],
            role=ProjectUserRoleType(payload["role"]),
        )
        if "user_info" in payload:
            user_info = self._parse_user_info_payload(payload["user_info"])
            project_user = project_user.add_info(user_info)
        return project_user

    @overload
    async def list_project_users(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        with_user_info: Literal[True],
    ) -> list[ProjectUserWithInfo]: ...

    @overload
    async def list_project_users(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        with_user_info: Literal[False] = ...,
    ) -> list[ProjectUser]: ...

    async def list_project_users(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        with_user_info: bool = False,
    ) -> list[ProjectUser] | list[ProjectUserWithInfo]:
        if org_name:
            url = (
                f"clusters/{cluster_name}/orgs/{org_name}/projects/{project_name}/users"
            )
        else:
            url = f"clusters/{cluster_name}/projects/{project_name}/users"

        async with self._request(
            "GET", url, params={"with_user_info": _to_query_bool(with_user_info)}
        ) as resp:
            resp.raise_for_status()
            return [self._parse_project_user(it) for it in await resp.json()]

    @overload
    async def get_project_user(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        user_name: str,
        with_user_info: Literal[True],
    ) -> ProjectUserWithInfo: ...

    @overload
    async def get_project_user(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        user_name: str,
        with_user_info: Literal[False] = ...,
    ) -> ProjectUser: ...

    async def get_project_user(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        user_name: str,
        with_user_info: bool = False,
    ) -> ProjectUser | ProjectUserWithInfo:
        if org_name:
            url = (
                f"clusters/{cluster_name}/orgs/{org_name}"
                f"/projects/{project_name}/users/{user_name}"
            )
        else:
            url = f"clusters/{cluster_name}/projects/{project_name}/users/{user_name}"

        async with self._request(
            "GET", url, params={"with_user_info": _to_query_bool(with_user_info)}
        ) as resp:
            resp.raise_for_status()
            return self._parse_project_user(await resp.json())

    @overload
    async def create_project_user(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        user_name: str,
        *,
        with_user_info: Literal[True],
        role: ProjectUserRoleType | None = None,
    ) -> ProjectUserWithInfo: ...

    @overload
    async def create_project_user(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        user_name: str,
        *,
        with_user_info: Literal[False] = ...,
        role: ProjectUserRoleType | None = None,
    ) -> ProjectUser: ...

    async def create_project_user(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        user_name: str,
        *,
        with_user_info: bool = False,
        role: ProjectUserRoleType | None = None,
    ) -> ProjectUser | ProjectUserWithInfo:
        payload = {
            "user_name": user_name,
        }
        if role:
            payload["role"] = role.value

        if org_name:
            url = (
                f"clusters/{cluster_name}/orgs/{org_name}/projects/{project_name}/users"
            )
        else:
            url = f"clusters/{cluster_name}/projects/{project_name}/users"

        async with self._request(
            "POST",
            url,
            json=payload,
            params={"with_user_info": _to_query_bool(with_user_info)},
        ) as resp:
            resp.raise_for_status()
            return self._parse_project_user(await resp.json())

    async def update_project_user(self, project_user: ProjectUser) -> None:
        payload = {
            "role": project_user.role.value,
        }

        if project_user.org_name:
            url = (
                f"clusters/{project_user.cluster_name}"
                f"/orgs/{project_user.org_name}"
                f"/projects/{project_user.project_name}"
                f"/users/{project_user.user_name}"
            )
        else:
            url = (
                f"clusters/{project_user.cluster_name}"
                f"/projects/{project_user.project_name}"
                f"/users/{project_user.user_name}"
            )

        async with self._request("PUT", url, json=payload) as resp:
            resp.raise_for_status()

    async def delete_project_user(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        user_name: str,
    ) -> None:
        if org_name:
            url = (
                f"clusters/{cluster_name}/orgs/{org_name}"
                f"/projects/{project_name}/users/{user_name}"
            )
        else:
            url = f"clusters/{cluster_name}/projects/{project_name}/users/{user_name}"

        async with self._request("DELETE", url) as resp:
            resp.raise_for_status()

    # OLD API:

    async def add_debt(
        self,
        cluster_name: str,
        credits: Decimal,
        idempotency_key: str,
        org_name: str | None = None,
        user_name: str | None = None,
    ) -> None:
        payload = {"credits": str(credits)}
        if org_name:
            payload["org_name"] = org_name
        if user_name:
            payload["user_name"] = user_name
        async with self._request(
            "POST",
            f"clusters/{cluster_name}/debts",
            json=payload,
            params={"idempotency_key": idempotency_key},
        ) as response:
            response.raise_for_status()


class AdminClient(AdminClientBase, AdminClientABC):
    def __new__(
        cls,
        *,
        base_url: URL | None,
        service_token: str | None = None,
        conn_timeout_s: int = 300,
        read_timeout_s: int = 100,
        conn_pool_size: int = 100,
        trace_configs: Sequence[aiohttp.TraceConfig] = (),
    ) -> Any:
        if base_url is None:
            return AdminClientDummy()
        return super().__new__(cls)

    def __init__(
        self,
        *,
        base_url: URL | None,
        service_token: str | None = None,
        conn_timeout_s: int = 300,
        read_timeout_s: int = 100,
        conn_pool_size: int = 100,
        trace_configs: Sequence[aiohttp.TraceConfig] = (),
    ):
        if base_url is not None and not base_url:
            msg = (
                "url argument should be http URL or None for secure-less configurations"
            )
            raise ValueError(msg)
        self._base_url = base_url
        self._service_token = service_token
        self._conn_timeout_s = conn_timeout_s
        self._read_timeout_s = read_timeout_s
        self._conn_pool_size = conn_pool_size
        self._trace_configs = trace_configs
        self._client: aiohttp.ClientSession | None = None

    async def __aenter__(self) -> Self:
        self._init()
        return self

    async def __aexit__(
        self,
        exc_typ: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def connect(self) -> None:
        self._init()

    async def close(self) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if not self._client:
            return
        await self._client.close()
        self._client = None

    def _init(self) -> None:
        if self._client:
            return
        if not self._base_url:
            return
        connector = aiohttp.TCPConnector(limit=self._conn_pool_size)
        timeout = aiohttp.ClientTimeout(
            connect=self._conn_timeout_s, total=self._read_timeout_s
        )
        self._client = aiohttp.ClientSession(
            headers=AdminClient.generate_auth_headers(self._service_token),
            connector=connector,
            timeout=timeout,
            trace_configs=list(self._trace_configs),
        )

    @asynccontextmanager
    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: Query | None = None,
        raise_for_status: bool = True,
        **kwargs: Any,
    ) -> AsyncIterator[aiohttp.ClientResponse]:
        assert self._client
        assert self._base_url
        url = self._base_url / path
        if params:
            url = url.with_query(params)
        async with self._client.request(method, url, **kwargs) as response:
            if raise_for_status:
                response.raise_for_status()
            yield response


class AdminClientDummy(AdminClientABC):
    async def list_cluster_skus(self, cluster_name: str) -> list[ClusterSKU]:
        return [self.DUMMY_CLUSTER_SKU]

    async def get_cluster_sku(self, cluster_name: str, sku_id: UUID) -> ClusterSKU:
        return self.DUMMY_CLUSTER_SKU

    async def create_cluster_sku(
        self, cluster_name: str, definition: SKUDefinition
    ) -> ClusterSKU:
        return self.DUMMY_CLUSTER_SKU

    async def update_cluster_sku(
        self, cluster_name: str, sku_id: UUID, definition: SKUDefinition
    ) -> ClusterSKU:
        return self.DUMMY_CLUSTER_SKU

    async def delete_cluster_sku(self, cluster_name: str, sku_id: UUID) -> None:
        pass

    DUMMY_CLUSTER_SKU = ClusterSKU(
        id=UUID(int=1),
        cluster_name="default",
        service="compute",
        tier="default",
        metric=SKUMetric(name="cpu", unit="count"),
        internal_metric=SKUMetric(name="cpu", unit="count"),
        name="cpu-allocation",
    )

    async def list_quota_profiles(self) -> list[QuotaProfileView]:
        return [self.DUMMY_QUOTA_PROFILE]

    async def get_quota_profile(self, profile_id: UUID) -> QuotaProfileView:
        return self.DUMMY_QUOTA_PROFILE

    async def create_quota_profile(
        self, definition: ProfileDefinition
    ) -> QuotaProfileView:
        return self.DUMMY_QUOTA_PROFILE

    async def update_quota_profile(
        self, profile_id: UUID, definition: ProfileDefinition
    ) -> QuotaProfileView:
        return self.DUMMY_QUOTA_PROFILE

    async def delete_quota_profile(self, profile_id: UUID) -> None:
        pass

    async def duplicate_quota_profile(
        self, profile_id: UUID, *, name: str | None = None
    ) -> QuotaProfileView:
        return self.DUMMY_QUOTA_PROFILE

    async def confirm_quota_profile(self, profile_id: UUID) -> QuotaProfileView:
        return self.DUMMY_QUOTA_PROFILE

    async def get_quota_profile_audit(
        self, profile_id: UUID
    ) -> list[QuotaProfileAudit]:
        return [self.DUMMY_QUOTA_PROFILE_AUDIT]

    async def get_cluster_quota_default(self, cluster_name: str) -> ClusterQuotaDefault:
        return ClusterQuotaDefault(
            cluster_name=cluster_name,
            revision=1,
            profile_id=self.DUMMY_QUOTA_PROFILE.id,
        )

    async def set_cluster_quota_default(
        self, cluster_name: str, request: SetClusterQuotaDefaultRequest
    ) -> ClusterQuotaDefault:
        return ClusterQuotaDefault(
            cluster_name=cluster_name,
            revision=request.expected_revision + 1,
            profile_id=request.profile_id,
        )

    async def backfill_cluster_quota_default(
        self, cluster_name: str, request: BackfillQuotaSchedulesRequest
    ) -> QuotaBackfillResult:
        return QuotaBackfillResult(assigned=1)

    async def list_quota_assignments(
        self,
        *,
        cluster_names: Sequence[str] = (),
        org_names: Sequence[str] = (),
        next_pair: QuotaAssignmentPair | None = None,
        page_size: int = 100,
    ) -> QuotaAssignmentPage:
        query = QuotaAssignmentsQuery(
            cluster_name=tuple(cluster_names),
            org_name=tuple(org_names),
            next_cluster_name=next_pair.cluster_name if next_pair else None,
            next_org_name=next_pair.org_name if next_pair else None,
            page_size=page_size,
        )
        query.to_query_params()
        membership = self.DUMMY_ORG_CLUSTER
        items = []
        matches_cluster = (
            not query.cluster_name or membership.cluster_name in query.cluster_name
        )
        matches_org = not query.org_name or membership.org_name in query.org_name
        follows_pair = next_pair is None or (
            membership.org_name,
            membership.cluster_name,
        ) > (next_pair.org_name, next_pair.cluster_name)
        if matches_cluster and matches_org and follows_pair:
            items.append(
                QuotaAssignmentSummary(
                    cluster_name=membership.cluster_name,
                    org_name=membership.org_name,
                    revision=1,
                    effective_profile=QuotaProfileReference(
                        id=self.DUMMY_QUOTA_PROFILE.id,
                        name=self.DUMMY_QUOTA_PROFILE.name,
                    ),
                )
            )
        return QuotaAssignmentPage(
            items=tuple(items), evaluated_at=datetime.now(timezone.utc)
        )

    async def list_cluster_quota_runtime(
        self,
        cluster_name: str,
        *,
        next_org_name: str | None = None,
        page_size: int = 100,
    ) -> QuotaRuntimePage:
        AdminClientBase._validate_path_segment(cluster_name, field_name="Cluster name")
        QuotaRuntimeQuery(next_org_name=next_org_name, page_size=page_size)
        page = await self.list_quota_assignments(
            cluster_names=(cluster_name,),
            next_pair=(
                QuotaAssignmentPair(cluster_name=cluster_name, org_name=next_org_name)
                if next_org_name is not None
                else None
            ),
            page_size=page_size,
        )
        items = []
        for item in page.items:
            view = await self.get_org_quota_runtime(cluster_name, item.org_name)
            items.append(
                QuotaRuntimePolicy.model_validate(
                    view.model_dump(exclude={"assignments"})
                )
            )
        return QuotaRuntimePage(cluster_name=cluster_name, items=tuple(items))

    async def get_org_quota_runtime(
        self, cluster_name: str, org_name: str
    ) -> QuotaRuntimeView:
        schedule = await self.get_org_quota_schedule(cluster_name, org_name)
        return QuotaRuntimeView(
            **schedule.model_dump(), evaluated_at=datetime.now(timezone.utc)
        )

    async def get_org_quota_schedule(
        self, cluster_name: str, org_name: str
    ) -> QuotaScheduleView:
        return QuotaScheduleView(
            cluster_name=cluster_name,
            org_name=org_name,
            revision=1,
            assignments=(
                QuotaAssignment(
                    profile_id=self.DUMMY_QUOTA_PROFILE.id,
                    starts_at=self.DUMMY_QUOTA_PROFILE.created_at,
                ),
            ),
            effective_profile=self.DUMMY_QUOTA_PROFILE,
        )

    async def replace_org_quota_schedule(
        self, cluster_name: str, org_name: str, request: ReplaceQuotaScheduleRequest
    ) -> QuotaScheduleView:
        assignments = tuple(
            QuotaAssignment(
                profile_id=item.profile_id,
                starts_at=item.starts_at or self.DUMMY_QUOTA_PROFILE.created_at,
                ends_at=item.ends_at,
            )
            for item in request.assignments
        )
        return QuotaScheduleView(
            cluster_name=cluster_name,
            org_name=org_name,
            revision=request.expected_revision + 1,
            assignments=assignments,
        )

    async def get_cluster_quota_default_audit(
        self, cluster_name: str, *, after_id: int = 0, limit: int = 100
    ) -> list[QuotaPolicyAudit]:
        # Validate pagination even though the dummy returns at most one entry.
        QuotaAuditQuery(after_id=after_id, limit=limit)
        if after_id >= 1:
            return []
        snapshot = await self.get_cluster_quota_default(cluster_name)
        return [
            QuotaPolicyAudit(
                id=1,
                cluster_name=cluster_name,
                org_name=None,
                actor="user",
                action="set_default",
                recorded_at=self.DUMMY_QUOTA_PROFILE.created_at,
                before=None,
                after=snapshot,
            )
        ]

    async def get_org_quota_schedule_audit(
        self, cluster_name: str, org_name: str, *, after_id: int = 0, limit: int = 100
    ) -> list[QuotaPolicyAudit]:
        # Validate pagination even though the dummy returns at most one entry.
        QuotaAuditQuery(after_id=after_id, limit=limit)
        if after_id >= 1:
            return []
        snapshot = await self.get_org_quota_schedule(cluster_name, org_name)
        return [
            QuotaPolicyAudit(
                id=1,
                cluster_name=cluster_name,
                org_name=org_name,
                actor="user",
                action="replace",
                recorded_at=self.DUMMY_QUOTA_PROFILE.created_at,
                before=None,
                after=snapshot,
            )
        ]

    # Like the other dummy entities, these fixtures are stateless.
    # Lifecycle, authorization, and SKU validation belong in API-backed tests.
    DUMMY_QUOTA_PROFILE = QuotaProfileView(
        id=UUID(int=1),
        name="default-cpu",
        cluster_name="default",
        quotas=(
            ProfileQuota(
                name="cpu",
                selectors=(SKUSelector(service="compute", metric="cpu"),),
                expected_unit="count",
                limit=Decimal("4"),
                mode="hard",
            ),
        ),
        version=1,
        status="draft",
        created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        updated_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        preview=(
            QuotaPreview(
                quota="cpu",
                sku_ids=(DUMMY_CLUSTER_SKU.id,),
                empty_selector_indexes=(),
                incompatible_sku_ids=(),
            ),
        ),
    )
    DUMMY_QUOTA_PROFILE_AUDIT = QuotaProfileAudit(
        id=1,
        profile_id=DUMMY_QUOTA_PROFILE.id,
        actor="user",
        action="create",
        recorded_at=DUMMY_QUOTA_PROFILE.created_at,
        before=None,
        after=QuotaProfile.model_validate(
            DUMMY_QUOTA_PROFILE.model_dump(exclude={"preview"})
        ),
    )

    DUMMY_USER = User(
        name="user",
        email="email@example.com",
    )
    DUMMY_CLUSTER = Cluster(
        name="default",
        default_credits=None,
        default_quota=_EMPTY_QUOTA,
        default_role=ClusterUserRoleType.USER,
    )
    DUMMY_CLUSTER_USER = ClusterUserWithInfo(
        cluster_name="default",
        user_name="user",
        role=ClusterUserRoleType.ADMIN,
        quota=_EMPTY_QUOTA,
        balance=_EMPTY_BALANCE,
        org_name=None,
        user_info=UserInfo(email="email@examle.com"),
    )
    DUMMY_ORG = Org(
        name="org",
        balance=_EMPTY_BALANCE,
        user_default_credits=None,
        notification_intervals=OrgNotificationIntervals(
            balance_projection_seconds=[
                60 * 60 * 24 * 7,
                60 * 60 * 24 * 3,
                60 * 60 * 24 * 1,
            ],
            balance_amount=[
                -100,
                -500,
            ],
            balance_depletion_seconds=[
                60 * 60 * 24 * 1,
                60 * 60 * 24 * 7,
            ],
        ),
    )
    DUMMY_ORG_CLUSTER = OrgCluster(
        org_name="org",
        cluster_name="default",
        balance=_EMPTY_BALANCE,
        quota=_EMPTY_QUOTA,
        storage_size=1024,
    )
    DUMMY_ORG_USER = OrgUserWithInfo(
        org_name="org",
        user_name="user",
        role=OrgUserRoleType.ADMIN,
        balance=_EMPTY_BALANCE,
        user_info=UserInfo(email="email@examle.com"),
    )
    DUMMY_PROJECT = Project(
        name="proj",
        cluster_name="cluster",
        org_name="org",
        is_default=False,
        default_role=ProjectUserRoleType.WRITER,
    )

    DUMMY_PROJECT_USER = ProjectUserWithInfo(
        project_name="proj",
        cluster_name="cluster",
        org_name="org",
        user_name="user",
        role=ProjectUserRoleType.ADMIN,
        user_info=UserInfo(email="email@examle.com"),
    )

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_typ: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        pass

    async def connect(self) -> None:
        pass

    async def close(self) -> None:
        pass

    async def aclose(self) -> None:
        pass

    async def get_missing_user_permissions(
        self, name: str, permissions: Sequence[Permission]
    ) -> Sequence[Permission]:
        return []

    async def get_missing_required_permissions(
        self, name: str, permissions: Sequence[Permission | Sequence[Permission]]
    ) -> Sequence[Permission]:
        _flatten_permission_requirements(permissions)
        return []

    async def list_users(self) -> list[User]:
        return [self.DUMMY_USER]

    @overload
    async def get_user(self, name: str) -> User: ...

    @overload
    async def get_user(
        self, name: str, *, headers: CIMultiDict[str] | None
    ) -> User: ...

    @overload
    async def get_user(
        self, name: str, *, include_clusters: Literal[True]
    ) -> tuple[User, list[ClusterUser]]: ...

    @overload
    async def get_user(
        self, name: str, *, include_projects: Literal[True]
    ) -> tuple[User, list[ProjectUser]]: ...

    @overload
    async def get_user(
        self,
        name: str,
        *,
        include_clusters: Literal[True],
        include_projects: Literal[True],
    ) -> tuple[User, list[ClusterUser], list[ProjectUser]]: ...

    @overload
    async def get_user(
        self,
        name: str,
        *,
        include_orgs: Literal[True],
        include_clusters: bool = False,
        include_projects: bool = False,
    ) -> GetUserResponse: ...

    async def get_user(
        self,
        name: str,
        *,
        headers: CIMultiDict[str] | None = None,
        include_orgs: bool = False,
        include_clusters: bool = False,
        include_projects: bool = False,
    ) -> GetUserRet:
        if include_orgs:
            return GetUserResponse(
                user=self.DUMMY_USER,
                orgs=[self.DUMMY_ORG_USER],
                clusters=[self.DUMMY_CLUSTER_USER],
                projects=[self.DUMMY_PROJECT_USER],
            )
        if include_clusters is None and include_projects is None:
            return self.DUMMY_USER
        if include_projects is None:
            return self.DUMMY_USER, [self.DUMMY_CLUSTER_USER]
        if include_clusters is None:
            return self.DUMMY_USER, [self.DUMMY_PROJECT_USER]
        return self.DUMMY_USER, [self.DUMMY_CLUSTER_USER], [self.DUMMY_PROJECT_USER]

    async def get_user_with_clusters(self, name: str) -> tuple[User, list[ClusterUser]]:
        return self.DUMMY_USER, [self.DUMMY_CLUSTER_USER]

    async def create_user(
        self,
        name: str,
        email: str,
        first_name: str | None = None,
        last_name: str | None = None,
        skip_auto_add_to_clusters: bool = False,
    ) -> User:
        return self.DUMMY_USER

    async def update_user(
        self,
        user: User,
    ) -> None:
        pass

    async def list_clusters(self) -> list[Cluster]:
        return [self.DUMMY_CLUSTER]

    async def get_cluster(self, name: str) -> Cluster:
        return self.DUMMY_CLUSTER

    async def create_cluster(
        self,
        name: str,
        headers: CIMultiDict[str] | None = None,
        default_credits: Decimal | None = None,
        default_quota: Quota = _EMPTY_QUOTA,
        default_role: ClusterUserRoleType = ClusterUserRoleType.USER,
    ) -> Cluster:
        return self.DUMMY_CLUSTER

    async def update_cluster(
        self,
        cluster: Cluster,
    ) -> None:
        pass

    async def delete_cluster(self, name: str) -> Cluster:
        raise NotImplementedError()

    @overload
    async def list_cluster_users(
        self,
        cluster_name: str,
        with_user_info: Literal[True],
        org_name: str | None = None,
    ) -> list[ClusterUserWithInfo]: ...

    @overload
    async def list_cluster_users(
        self,
        cluster_name: str,
        with_user_info: Literal[False] = ...,
        org_name: str | None = None,
    ) -> list[ClusterUser]: ...

    async def list_cluster_users(
        self,
        cluster_name: str,
        with_user_info: bool = False,
        org_name: str | None = None,
    ) -> list[ClusterUser] | list[ClusterUserWithInfo]:
        return [self.DUMMY_CLUSTER_USER]

    @overload
    async def get_cluster_user(
        self,
        cluster_name: str,
        user_name: str,
        with_user_info: Literal[True] = ...,
        org_name: str | None = None,
    ) -> ClusterUserWithInfo: ...

    @overload
    async def get_cluster_user(
        self,
        cluster_name: str,
        user_name: str,
        with_user_info: Literal[False] = ...,
        org_name: str | None = None,
    ) -> ClusterUser: ...

    async def get_cluster_user(
        self,
        cluster_name: str,
        user_name: str,
        with_user_info: bool = False,
        org_name: str | None = None,
    ) -> ClusterUser | ClusterUserWithInfo:
        return self.DUMMY_CLUSTER_USER

    @overload
    async def create_cluster_user(
        self,
        cluster_name: str,
        user_name: str,
        role: ClusterUserRoleType,
        *,
        with_user_info: Literal[True],
        quota: Quota | None = None,
        balance: Balance | None = None,
        org_name: str | None = None,
    ) -> ClusterUserWithInfo: ...

    @overload
    async def create_cluster_user(
        self,
        cluster_name: str,
        user_name: str,
        role: ClusterUserRoleType,
        *,
        with_user_info: Literal[False] = ...,
        quota: Quota | None = None,
        balance: Balance | None = None,
        org_name: str | None = None,
    ) -> ClusterUser: ...

    async def create_cluster_user(
        self,
        cluster_name: str,
        user_name: str,
        role: ClusterUserRoleType,
        *,
        quota: Quota | None = None,
        balance: Balance | None = None,
        with_user_info: bool = False,
        org_name: str | None = None,
    ) -> ClusterUser | ClusterUserWithInfo:
        return self.DUMMY_CLUSTER_USER

    @overload
    async def update_cluster_user(
        self, cluster_user: ClusterUser, with_user_info: Literal[True]
    ) -> ClusterUserWithInfo: ...

    @overload
    async def update_cluster_user(
        self, cluster_user: ClusterUser, with_user_info: Literal[False] = ...
    ) -> ClusterUser: ...

    async def update_cluster_user(
        self, cluster_user: ClusterUser, with_user_info: bool = False
    ) -> ClusterUser | ClusterUserWithInfo:
        return self.DUMMY_CLUSTER_USER

    async def delete_cluster_user(
        self, cluster_name: str, user_name: str, org_name: str | None = None
    ) -> None:
        pass

    @overload
    async def update_cluster_user_quota(
        self,
        cluster_name: str,
        user_name: str,
        quota: Quota,
        *,
        with_user_info: Literal[True],
        idempotency_key: str | None = None,
        org_name: str | None = None,
    ) -> ClusterUserWithInfo: ...

    @overload
    async def update_cluster_user_quota(
        self,
        cluster_name: str,
        user_name: str,
        quota: Quota,
        *,
        with_user_info: Literal[False] = ...,
        idempotency_key: str | None = None,
        org_name: str | None = None,
    ) -> ClusterUser: ...

    async def update_cluster_user_quota(
        self,
        cluster_name: str,
        user_name: str,
        quota: Quota,
        *,
        with_user_info: bool = False,
        idempotency_key: str | None = None,
        org_name: str | None = None,
    ) -> ClusterUser | ClusterUserWithInfo:
        return self.DUMMY_CLUSTER_USER

    @overload
    async def update_cluster_user_quota_by_delta(
        self,
        cluster_name: str,
        user_name: str,
        delta: Quota,
        *,
        with_user_info: Literal[True],
        idempotency_key: str | None = None,
        org_name: str | None = None,
    ) -> ClusterUserWithInfo: ...

    @overload
    async def update_cluster_user_quota_by_delta(
        self,
        cluster_name: str,
        user_name: str,
        delta: Quota,
        *,
        with_user_info: Literal[False] = ...,
        idempotency_key: str | None = None,
        org_name: str | None = None,
    ) -> ClusterUser: ...

    async def update_cluster_user_quota_by_delta(
        self,
        cluster_name: str,
        user_name: str,
        delta: Quota,
        *,
        with_user_info: bool = False,
        idempotency_key: str | None = None,
        org_name: str | None = None,
    ) -> ClusterUser | ClusterUserWithInfo:
        return self.DUMMY_CLUSTER_USER

    async def charge_org_cluster(
        self,
        cluster_name: str,
        org_name: str,
        amount: Decimal,
        *,
        idempotency_key: str | None = None,
    ) -> OrgCluster:
        return self.DUMMY_ORG_CLUSTER

    async def create_org_cluster(
        self,
        cluster_name: str,
        org_name: str,
        quota: Quota = _EMPTY_QUOTA,
        balance: Balance = _EMPTY_BALANCE,
        default_quota: Quota = _EMPTY_QUOTA,
        default_credits: Decimal | None = None,
        default_role: ClusterUserRoleType = ClusterUserRoleType.USER,
        storage_size: int | None = None,
    ) -> OrgCluster:
        return self.DUMMY_ORG_CLUSTER

    async def list_org_clusters(self, cluster_name: str) -> list[OrgCluster]:
        return [self.DUMMY_ORG_CLUSTER]

    async def get_org_cluster(
        self,
        cluster_name: str,
        org_name: str,
    ) -> OrgCluster:
        return self.DUMMY_ORG_CLUSTER

    async def update_org_cluster(self, org_cluster: OrgCluster) -> None:
        pass

    async def delete_org_cluster(
        self,
        cluster_name: str,
        org_name: str,
    ) -> None:
        pass

    async def update_org_cluster_defaults(
        self,
        cluster_name: str,
        org_name: str,
        default_quota: Quota = _EMPTY_QUOTA,
        default_credits: Decimal | None = None,
        default_role: ClusterUserRoleType = ClusterUserRoleType.USER,
    ) -> OrgCluster:
        return self.DUMMY_ORG_CLUSTER

    async def update_org_cluster_quota(
        self,
        cluster_name: str,
        org_name: str,
        quota: Quota,
        *,
        idempotency_key: str | None = None,
    ) -> OrgCluster:
        return self.DUMMY_ORG_CLUSTER

    async def update_org_cluster_quota_by_delta(
        self,
        cluster_name: str,
        org_name: str,
        delta: Quota,
        *,
        idempotency_key: str | None = None,
    ) -> OrgCluster:
        return self.DUMMY_ORG_CLUSTER

    async def update_org_cluster_balance(
        self,
        cluster_name: str,
        org_name: str,
        credits: Decimal | None,
        *,
        idempotency_key: str | None = None,
    ) -> OrgCluster:
        return self.DUMMY_ORG_CLUSTER

    async def update_org_cluster_balance_by_delta(
        self,
        cluster_name: str,
        org_name: str,
        delta: Decimal,
        *,
        idempotency_key: str | None = None,
    ) -> OrgCluster:
        return self.DUMMY_ORG_CLUSTER

    async def list_orgs(self) -> list[Org]:
        return [self.DUMMY_ORG]

    async def get_org(self, name: str) -> Org:
        return self.DUMMY_ORG

    async def create_org(
        self,
        name: str,
        skip_auto_add_to_clusters: bool = False,
        user_default_credits: Decimal | None = None,
    ) -> Org:
        return self.DUMMY_ORG

    async def delete_org(self, name: str) -> Org:
        raise NotImplementedError()

    async def charge_org(
        self,
        org_name: str,
        amount: Decimal,
        *,
        idempotency_key: str | None = None,
    ) -> Org:
        return self.DUMMY_ORG

    async def update_org_balance(
        self,
        org_name: str,
        credits: Decimal | None,
        *,
        idempotency_key: str | None = None,
    ) -> Org:
        return self.DUMMY_ORG

    async def update_org_balance_by_delta(
        self,
        org_name: str,
        delta: Decimal,
        *,
        idempotency_key: str | None = None,
    ) -> Org:
        return self.DUMMY_ORG

    async def update_org(
        self,
        org_name: str,
        default_credits: Decimal | None,
        notification_intervals: OrgNotificationIntervals | None = None,
    ) -> Org:
        return self.DUMMY_ORG

    async def update_org_defaults(
        self,
        org_name: str,
        default_credits: Decimal | None,
        notification_intervals: OrgNotificationIntervals | None = None,
    ) -> Org:
        return await self.update_org(
            org_name=org_name,
            default_credits=default_credits,
            notification_intervals=notification_intervals,
        )

    #  org user

    @overload
    async def list_org_users(
        self,
        org_name: str,
        with_user_info: Literal[True],
        roles: list[OrgUserRoleType] | None = None,
    ) -> list[OrgUserWithInfo]: ...

    @overload
    async def list_org_users(
        self,
        org_name: str,
        with_user_info: Literal[False] = ...,
        roles: list[OrgUserRoleType] | None = None,
    ) -> list[OrgUser]: ...

    async def list_org_users(
        self,
        org_name: str,
        with_user_info: bool = False,
        roles: list[OrgUserRoleType] | None = None,
    ) -> list[OrgUser] | list[OrgUserWithInfo]:
        return [self.DUMMY_ORG_USER]

    @overload
    async def get_org_user(
        self, org_name: str, user_name: str, with_user_info: Literal[True]
    ) -> OrgUserWithInfo: ...

    @overload
    async def get_org_user(
        self, org_name: str, user_name: str, with_user_info: Literal[False] = ...
    ) -> OrgUser: ...

    async def get_org_user(
        self, org_name: str, user_name: str, with_user_info: bool = False
    ) -> OrgUser | OrgUserWithInfo:
        return self.DUMMY_ORG_USER

    @overload
    async def create_org_user(
        self,
        org_name: str,
        user_name: str,
        role: OrgUserRoleType,
        with_user_info: Literal[True],
        balance: Balance | None = None,
    ) -> OrgUserWithInfo: ...

    @overload
    async def create_org_user(
        self,
        org_name: str,
        user_name: str,
        role: OrgUserRoleType,
        with_user_info: Literal[False] = ...,
        balance: Balance | None = None,
    ) -> OrgUser: ...

    async def create_org_user(
        self,
        org_name: str,
        user_name: str,
        role: OrgUserRoleType,
        with_user_info: bool = False,
        balance: Balance | None = None,
    ) -> OrgUser | OrgUserWithInfo:
        return self.DUMMY_ORG_USER

    @overload
    async def update_org_user(
        self, org_user: OrgUser, with_user_info: Literal[True]
    ) -> OrgUserWithInfo: ...

    @overload
    async def update_org_user(
        self, org_user: OrgUser, with_user_info: Literal[False] = ...
    ) -> OrgUser: ...

    async def update_org_user(
        self, org_user: OrgUser, with_user_info: bool = False
    ) -> OrgUser | OrgUserWithInfo:
        return self.DUMMY_ORG_USER

    @overload
    async def update_org_user_balance(
        self,
        org_name: str,
        user_name: str,
        credits: Decimal | None,
        *,
        with_user_info: Literal[True],
        idempotency_key: str | None = None,
    ) -> OrgUserWithInfo: ...

    @overload
    async def update_org_user_balance(
        self,
        org_name: str,
        user_name: str,
        credits: Decimal | None,
        *,
        with_user_info: Literal[False] = ...,
        idempotency_key: str | None = None,
    ) -> OrgUser: ...

    async def update_org_user_balance(
        self,
        org_name: str,
        user_name: str,
        credits: Decimal | None,
        *,
        with_user_info: bool = False,
        idempotency_key: str | None = None,
    ) -> OrgUser | OrgUserWithInfo:
        return self.DUMMY_ORG_USER

    @overload
    async def update_org_user_balance_by_delta(
        self,
        org_name: str,
        user_name: str,
        delta: Decimal,
        *,
        with_user_info: Literal[True],
        idempotency_key: str | None = None,
    ) -> OrgUserWithInfo: ...

    @overload
    async def update_org_user_balance_by_delta(
        self,
        org_name: str,
        user_name: str,
        delta: Decimal,
        *,
        with_user_info: Literal[False] = ...,
        idempotency_key: str | None = None,
    ) -> OrgUser: ...

    async def update_org_user_balance_by_delta(
        self,
        org_name: str,
        user_name: str,
        delta: Decimal,
        *,
        with_user_info: bool = False,
        idempotency_key: str | None = None,
    ) -> OrgUser | OrgUserWithInfo:
        return self.DUMMY_ORG_USER

    @overload
    async def charge_org_user(
        self,
        org_name: str,
        user_name: str,
        amount: Decimal,
        *,
        with_user_info: Literal[True],
        idempotency_key: str | None = None,
    ) -> OrgUserWithInfo: ...

    @overload
    async def charge_org_user(
        self,
        org_name: str,
        user_name: str,
        amount: Decimal,
        *,
        with_user_info: Literal[False] = ...,
        idempotency_key: str | None = None,
    ) -> OrgUser: ...

    async def charge_org_user(
        self,
        org_name: str,
        user_name: str,
        amount: Decimal,
        *,
        with_user_info: bool = False,
        idempotency_key: str | None = None,
    ) -> OrgUser | OrgUserWithInfo:
        return self.DUMMY_ORG_USER

    async def delete_org_user(self, org_name: str, user_name: str) -> None:
        pass

    # projects

    async def create_project(
        self,
        name: str,
        cluster_name: str,
        org_name: str | None,
        is_default: bool = False,
        default_role: ProjectUserRoleType = ProjectUserRoleType.WRITER,
        has_virtual_kube: bool | None = None,
    ) -> Project:
        return self.DUMMY_PROJECT

    async def list_projects(
        self, cluster_name: str, org_name: str | None = None
    ) -> list[Project]:
        return [self.DUMMY_PROJECT]

    async def get_project(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
    ) -> Project:
        return self.DUMMY_PROJECT

    async def update_project(self, project: Project) -> None:
        pass

    async def delete_project(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
    ) -> None:
        pass

    #  project user

    @overload
    async def list_project_users(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        with_user_info: Literal[True],
    ) -> list[ProjectUserWithInfo]: ...

    @overload
    async def list_project_users(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        with_user_info: Literal[False] = ...,
    ) -> list[ProjectUser]: ...

    async def list_project_users(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        with_user_info: bool = False,
    ) -> list[ProjectUser] | list[ProjectUserWithInfo]:
        return [self.DUMMY_PROJECT_USER]

    @overload
    async def get_project_user(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        user_name: str,
        with_user_info: Literal[True],
    ) -> ProjectUserWithInfo: ...

    @overload
    async def get_project_user(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        user_name: str,
        with_user_info: Literal[False] = ...,
    ) -> ProjectUser: ...

    async def get_project_user(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        user_name: str,
        with_user_info: bool = False,
    ) -> ProjectUser | ProjectUserWithInfo:
        return self.DUMMY_PROJECT_USER

    @overload
    async def create_project_user(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        user_name: str,
        *,
        with_user_info: Literal[True],
        role: ProjectUserRoleType | None = None,
    ) -> ProjectUserWithInfo: ...

    @overload
    async def create_project_user(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        user_name: str,
        *,
        with_user_info: Literal[False] = ...,
        role: ProjectUserRoleType | None = None,
    ) -> ProjectUser: ...

    async def create_project_user(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        user_name: str,
        *,
        with_user_info: bool = False,
        role: ProjectUserRoleType | None = None,
    ) -> ProjectUser | ProjectUserWithInfo:
        return self.DUMMY_PROJECT_USER

    async def update_project_user(self, project_user: ProjectUser) -> None:
        pass

    async def delete_project_user(
        self,
        project_name: str,
        cluster_name: str,
        org_name: str | None,
        user_name: str,
    ) -> None:
        pass

    async def add_debt(
        self,
        cluster_name: str,
        credits: Decimal,
        idempotency_key: str,
        org_name: str | None = None,
        user_name: str | None = None,
    ) -> None:
        pass


def _flatten_permission_requirements(
    permissions: Sequence[Permission | Sequence[Permission]],
) -> list[Permission]:
    flat_permissions = []
    for permission in permissions:
        if isinstance(permission, Permission):
            flat_permissions.append(permission)
        elif permission:
            flat_permissions.extend(permission)
        else:
            msg = "Permission alternative groups must not be empty."
            raise ValueError(msg)
    return flat_permissions


async def _read_permission_response(
    response: aiohttp.ClientResponse, field: str
) -> list[Permission]:
    msg = (
        "Invalid permission listing response"
        if field == "permissions"
        else "Invalid permission check response"
    )
    try:
        payload = await response.json()
        permissions = payload.get(field) if isinstance(payload, dict) else None
        if not isinstance(permissions, list):
            raise InvalidPermissionResponse(msg)

        parsed = []
        for permission in permissions:
            if not isinstance(permission, dict):
                raise InvalidPermissionResponse(msg)
            uri, action = permission.get("uri"), permission.get("action")
            if not isinstance(uri, str) or not isinstance(action, str):
                raise InvalidPermissionResponse(msg)
            parsed.append(Permission.from_raw_uri(uri, action))
        return parsed
    except InvalidPermissionResponse:
        raise
    except (ValueError, aiohttp.ContentTypeError) as exc:
        raise InvalidPermissionResponse(msg) from exc


def _permission_check_key(permission: Permission) -> Permission:
    uri = permission.uri
    path = uri.path
    if path != "/" and ("//" in path or path.endswith("/")):
        path = "/" + "/".join(part for part in path.split("/") if part)
        return Permission(uri.with_path(path), permission.action)
    return permission


async def _raise_for_status(resp: aiohttp.ClientResponse) -> None:
    if 400 <= resp.status:
        details: str
        try:
            obj = await resp.json()
        except asyncio.CancelledError:
            raise
        except Exception:
            # ignore any error with reading message body
            details = resp.reason  # type: ignore
        else:
            error = obj.get("error") if isinstance(obj, dict) else None
            details = error if isinstance(error, str) else str(obj)
        raise aiohttp.ClientResponseError(
            resp.request_info,
            resp.history,
            status=resp.status,
            message=details,
            headers=resp.headers,
        )
