"""What Hawk AI pushed to a security tool, and the response actions it asked a tool to take (HK-00.03.76;
migration 0136_connector_push_and_response).

- ConnectorPushItem: one row per connector, kind and value, for every decision Hawk AI sent out and owns: a Microsoft
  Defender for Cloud Apps app tag (kind "mdca_tag") or a CrowdStrike Falcon custom IOC (kind "crowdstrike_ioc"). Hawk
  AI only ever changes or removes the items it has a row for, never one an administrator made in the vendor's console
  (the Defender for Endpoint indicators of HK-00.03.72 keep their own table, defender_indicators).
- DefenderResponseAction: a Microsoft Defender for Endpoint machine action (isolate, restrict app execution, antivirus
  scan, investigation package) requested from a Hawk AI finding, who asked and who approved it, and what Defender
  says about it.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Index, String, Text, false, func, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import UUIDPrimaryKeyMixin
from app.db.session import Base

#: The states of a Defender response action that is still open (migration 0136 makes the same partial index).
OPEN_STATES_SQL = "state IN ('pending_approval', 'approving', 'submitted', 'in_progress')"


class ConnectorPushItem(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "connector_push_items"
    __table_args__ = (
        Index("uq_connector_push_item", "connector_id", "kind", "item_value", unique=True),
        Index("idx_connector_push_items_tenant", "tenant_id", "connector_id", "kind"),
    )

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    connector_id: Mapped[str] = mapped_column(ForeignKey("connectors.id", ondelete="CASCADE"), nullable=False)
    #: mdca_tag | crowdstrike_ioc
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    #: The MDCA app id, or the IOC's domain.
    item_value: Mapped[str] = mapped_column(String(512), nullable=False)
    #: mdca_tag: unsanctioned | monitored; crowdstrike_ioc: prevent | detect
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    app_key: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    app_label: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    reason: Mapped[str] = mapped_column(String(32), nullable=False, default="", server_default="")
    #: The vendor's id for what Hawk AI made (an IOC id), when it has one.
    external_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    #: active | failed
    state: Mapped[str] = mapped_column(String(16), nullable=False, default="active", server_default="active")
    failure_reason: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_synced_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class DefenderResponseAction(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "defender_response_actions"
    __table_args__ = (
        Index("idx_defender_response_actions_tenant", "tenant_id", "connector_id", "state"),
        Index("idx_defender_response_actions_machine", "tenant_id", "machine_id"),
        # One open request per connector, device and action (asked for, being approved, or running in Defender).
        Index(
            "uq_defender_response_open",
            "connector_id",
            "machine_id",
            "action",
            unique=True,
            postgresql_where=text(OPEN_STATES_SQL),
            sqlite_where=text(OPEN_STATES_SQL),
        ),
    )

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    connector_id: Mapped[str] = mapped_column(ForeignKey("connectors.id", ondelete="CASCADE"), nullable=False)
    #: Defender's machine id, from Hawk AI's own copy of the Defender device list (never from the request).
    machine_id: Mapped[str] = mapped_column(String(64), nullable=False)
    device_name: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    #: isolate | release_isolation | restrict_app_execution | remove_app_restriction | antivirus_scan | collect_investigation_package
    action: Mapped[str] = mapped_column(String(48), nullable=False)
    params: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    comment: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    finding_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    requested_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    #: "Allow the requester to approve" as it was when the action was asked for (changing it later does not apply).
    allow_self_approval: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())
    #: The request's parameters, sealed when it was asked for and checked again when it is approved.
    parameter_hash: Mapped[str] = mapped_column(String(128), nullable=False, default="", server_default="")
    approved_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    approved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    #: pending_approval | approving | rejected | submitted | in_progress | succeeded | failed | cancelled | timed_out
    state: Mapped[str] = mapped_column(String(24), nullable=False, default="pending_approval", server_default="pending_approval")
    #: The machine action's id and status in Defender for Endpoint.
    mde_action_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    mde_status: Mapped[str] = mapped_column(String(32), nullable=False, default="", server_default="")
    error: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    evidence_node_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    last_polled_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
