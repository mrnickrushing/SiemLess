"""Schemas for Case Management."""
from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, Field


class CaseCreate(BaseModel):
    title: str
    description: Optional[str] = None
    severity: str = "medium"
    assigned_to: Optional[str] = None
    # Auto-grouped cases store structured metadata here; manually created
    # cases may use ordinary string tags.
    tags: Optional[list[str] | dict[str, Any]] = None


class CaseUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    status: Optional[str] = None
    severity: Optional[str] = None
    assigned_to: Optional[str] = None
    tags: Optional[list[str] | dict[str, Any]] = None
    closed_at: Optional[datetime] = None
    resolution_reason: Optional[str] = Field(default=None, max_length=4000)


class CaseRead(BaseModel):
    model_config = {"from_attributes": True}

    id: str
    title: str
    description: Optional[str] = None
    status: str
    severity: str
    assigned_to: Optional[str] = None
    created_by: str
    created_at: datetime
    updated_at: datetime
    closed_at: Optional[datetime] = None
    resolution_reason: Optional[str] = None
    tags: Optional[list[str] | dict[str, Any]] = None


class CaseTaskCreate(BaseModel):
    title: str = Field(min_length=1, max_length=500)
    description: Optional[str] = Field(default=None, max_length=4000)
    assigned_to: Optional[str] = Field(default=None, max_length=255)
    due_at: Optional[datetime] = None


class CaseTaskUpdate(BaseModel):
    title: Optional[str] = Field(default=None, min_length=1, max_length=500)
    description: Optional[str] = Field(default=None, max_length=4000)
    assigned_to: Optional[str] = Field(default=None, max_length=255)
    due_at: Optional[datetime] = None
    completed: Optional[bool] = None


class CaseTaskRead(BaseModel):
    model_config = {"from_attributes": True}

    id: str
    case_id: str
    title: str
    description: Optional[str] = None
    assigned_to: Optional[str] = None
    due_at: Optional[datetime] = None
    completed: bool
    completed_at: Optional[datetime] = None
    completed_by: Optional[str] = None
    created_by: str
    created_at: datetime
    updated_at: datetime


class CaseList(BaseModel):
    total: int
    page: int
    page_size: int
    items: list[CaseRead]


class CaseCommentCreate(BaseModel):
    author: Optional[str] = None  # ignored: the author is whoever is signed in
    body: str = Field(min_length=1, max_length=20000)


class CaseCommentRead(BaseModel):
    model_config = {"from_attributes": True}

    id: str
    case_id: str
    author: str
    body: str
    created_at: datetime


class CaseArtifactCreate(BaseModel):
    artifact_type: str  # ip/hash/file/url/domain
    value: str
    notes: Optional[str] = None


class CaseArtifactRead(BaseModel):
    model_config = {"from_attributes": True}

    id: str
    case_id: str
    artifact_type: str
    value: str
    notes: Optional[str] = None
    created_at: datetime


class LinkEventsRequest(BaseModel):
    event_ids: list[str]


class LinkAlertsRequest(BaseModel):
    alert_ids: list[str]


class CaseTimelineItem(BaseModel):
    type: str  # event/alert/comment
    id: str
    timestamp: datetime
    summary: str
    detail: Optional[Any] = None
