from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Event(BaseModel):
    """Normalized security event. This is the common schema used by the detection engine."""

    id: Optional[int] = None
    timestamp: datetime = Field(default_factory=utc_now)
    source: str = Field(default="unknown", description="Log source type, e.g. auth/app/firewall")
    host: str = Field(default="unknown")
    user: Optional[str] = None
    src_ip: Optional[str] = None
    action: Optional[str] = None
    status: Optional[str] = None
    severity: int = Field(default=0, ge=0, le=10)
    message: str = Field(default="")
    raw: str = Field(default="", description="Original raw log line")
    metadata: Dict[str, Any] = Field(default_factory=dict)


class RuleWindow(BaseModel):
    minutes: int = Field(default=5, ge=1, le=1440)
    threshold: int = Field(default=5, ge=1, le=100000)


class RuleMatch(BaseModel):
    source: Optional[str] = None
    action: Optional[str] = None
    status: Optional[str] = None
    host: Optional[str] = None
    user: Optional[str] = None
    message_contains: Optional[str] = None


class RuleCondition(BaseModel):
    # simple equals-based condition map for flexibility (field -> value)
    equals: Dict[str, Any] = Field(default_factory=dict)
    contains: Dict[str, str] = Field(default_factory=dict)


class AlertSpec(BaseModel):
    message: str = Field(default="Rule triggered")


class Rule(BaseModel):
    id: str
    name: str
    description: str = ""
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    enabled: bool = True
    match: RuleMatch = Field(default_factory=RuleMatch)
    condition: RuleCondition = Field(default_factory=RuleCondition)
    window: RuleWindow = Field(default_factory=RuleWindow)
    group_by: List[str] = Field(default_factory=lambda: ["src_ip"])
    alert: AlertSpec = Field(default_factory=AlertSpec)
    mitre: List[str] = Field(default_factory=list)
    tags: List[str] = Field(default_factory=list)


class Alert(BaseModel):
    id: Optional[int] = None
    timestamp: datetime = Field(default_factory=utc_now)
    rule_id: str
    rule_name: str
    severity: str
    message: str
    group: Dict[str, Any] = Field(default_factory=dict)
    evidence: List[Dict[str, Any]] = Field(default_factory=list)
    count: int = 0
    mitre: List[str] = Field(default_factory=list)
    tags: List[str] = Field(default_factory=list)
    status: Literal["new", "acknowledged", "closed"] = "new"
