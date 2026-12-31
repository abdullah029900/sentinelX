"""Pydantic request/response schemas (API contracts)."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Generic, Optional, TypeVar

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

T = TypeVar("T")


# ---------------------------------------------------------------- auth

class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)
    remember_me: bool = False


class RegisterRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    confirm_password: str

    @field_validator("confirm_password")
    @classmethod
    def passwords_match(cls, v, info):
        if "password" in info.data and v != info.data["password"]:
            raise ValueError("Passwords do not match")
        return v

    @field_validator("password")
    @classmethod
    def password_strength(cls, v):
        if len(v) < 8:
            raise ValueError("Password must be at least 8 characters")
        has_upper = any(c.isupper() for c in v)
        has_lower = any(c.islower() for c in v)
        has_digit = any(c.isdigit() for c in v)
        if not (has_upper and has_lower and has_digit):
            raise ValueError("Password must contain uppercase, lowercase and a digit")
        return v


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    user: "UserOut"


class RefreshRequest(BaseModel):
    refresh_token: str


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    email: str
    role: str
    is_active: bool
    created_at: datetime


# ---------------------------------------------------------------- pagination

class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    page: int
    page_size: int
    pages: int


# ---------------------------------------------------------------- events

class SecurityEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    source: str
    source_ip: Optional[str] = None
    event_type: str
    category: str
    severity: str
    description: str
    investigation: str
    timestamp: datetime


class EventFilter(BaseModel):
    q: str = ""                     # free-text search over description/source/type
    severity: Optional[str] = None
    category: Optional[str] = None
    event_type: Optional[str] = None
    source: Optional[str] = None
    start: Optional[datetime] = None
    end: Optional[datetime] = None
    page: int = Field(1, ge=1)
    page_size: int = Field(25, ge=1, le=500)
    order_by: str = Field("timestamp", pattern="^(timestamp|severity|source|event_type)$")
    order_dir: str = Field("desc", pattern="^(asc|desc)$")


class LogIngestRequest(BaseModel):
    """Normalized log ingestion — the primary event pipeline entry point."""
    source: str = Field(min_length=1, max_length=120)
    log_type: str = Field(default="syslog", pattern="^(linux_auth|windows_event|syslog|json|raw)$")
    content: str = Field(min_length=1, max_length=2_000_000)  # raw lines or JSON lines


class MarkEventRequest(BaseModel):
    investigation: str = Field(pattern="^(unassigned|reviewing|cleared)$")


# ---------------------------------------------------------------- alerts & incidents

class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_id: Optional[int] = None
    rule_id: str
    title: str
    severity: str
    status: str
    description: str
    created_at: datetime


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    description: str = ""
    severity: str = Field(pattern="^(critical|high|medium|low|info)$")
    source: str = Field(default="manual", max_length=120)
    assigned_to: Optional[int] = None


class IncidentUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[str] = None
    status: Optional[str] = Field(default=None, pattern="^(new|investigating|contained|resolved|closed)$")
    assigned_to: Optional[int] = None


class NoteCreate(BaseModel):
    content: str = Field(min_length=1, max_length=8000)


class EvidenceCreate(BaseModel):
    kind: str = Field(default="log", max_length=40)
    ref: str = Field(default="", max_length=64)
    description: str = Field(default="", max_length=4000)
    payload: Optional[dict[str, Any]] = None


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_ref: str
    title: str
    description: str
    severity: str
    status: str
    source: str
    detected_at: datetime
    assigned_to: Optional[int] = None
    assignee_name: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class IncidentDetail(IncidentOut):
    notes: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = []


# ---------------------------------------------------------------- assets

class AssetCreate(BaseModel):
    hostname: str = Field(min_length=1, max_length=120)
    ip_address: str = Field(min_length=1, max_length=64)
    operating_system: str = "Unknown"
    asset_type: str = "host"
    status: str = Field(default="online", pattern="^(online|offline|warning|critical)$")


class AssetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    hostname: str
    ip_address: str
    operating_system: str
    asset_type: str
    status: str
    last_seen: datetime
    created_at: datetime


# ---------------------------------------------------------------- FIM

class FimWatchRequest(BaseModel):
    directories: list[str] = Field(min_length=1, max_length=50)


class FimRecordOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    file_path: str
    sha256_hash: str
    size_bytes: int
    change_type: str
    directory: str
    prev_hash: Optional[str] = None
    timestamp: datetime


# ---------------------------------------------------------------- threat intel

class IndicatorRequest(BaseModel):
    value: str = Field(min_length=3, max_length=512)
    note: str = ""


class IndicatorOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    indicator: str
    indicator_type: str
    reputation: str
    risk_score: float
    source: str
    context: Optional[dict[str, Any]] = None
    last_seen: datetime
    created_at: datetime


class InvestigationCreate(BaseModel):
    verdict: str = Field(pattern="^(malicious|suspicious|clean|unknown)$")
    confidence: str = Field(default="medium", pattern="^(low|medium|high)$")
    notes: str = Field(default="", max_length=8000)


# ---------------------------------------------------------------- automation

class AutomationTaskOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    key: str
    name: str
    description: str
    category: str
    config: dict[str, Any] = {}
    min_role: str
    last_status: str
    last_run_id: Optional[int] = None
    updated_at: datetime


class AutomationRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    task_id: int
    status: str
    started_at: datetime
    finished_at: Optional[datetime] = None
    execution_time: float
    trigger: str
    triggered_by: str
    result: Optional[dict[str, Any]] = None
    error: Optional[str] = None


class AutomationConfigUpdate(BaseModel):
    config: dict[str, Any]


# ---------------------------------------------------------------- red team

class ReconRequest(BaseModel):
    target: str = Field(min_length=3, max_length=253)


class ScanRequest(BaseModel):
    target: str = Field(min_length=3, max_length=253)
    ports: str = Field(default="1-1024", max_length=200)
    timeout: float = Field(default=2.0, ge=0.1, le=10.0)


class WebSecRequest(BaseModel):
    target: str = Field(min_length=3, max_length=253)
    use_https: bool = True


# ---------------------------------------------------------------- reporting

class ReportRequest(BaseModel):
    report_type: str = Field(pattern="^(soc_activity|incidents|file_integrity|threat_intelligence|network_assessment|automation)$")
    title: Optional[str] = None
    format: str = Field(default="pdf", pattern="^(pdf|csv|json)$")
    days: int = Field(default=30, ge=1, le=365)


class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    report_type: str
    title: str
    format: str
    params: Optional[dict[str, Any]] = None
    generated_by: str
    created_at: datetime
    size: Optional[int] = None
    file_name: Optional[str] = None


# ---------------------------------------------------------------- settings

class SettingsUpdate(BaseModel):
    authorized_targets: Optional[str] = None
    detection_thresholds: Optional[dict[str, int]] = None
    fim_directories: Optional[str] = None
    virustotal_api_key: Optional[str] = None
    abuseipdb_api_key: Optional[str] = None
    scheduler_enabled: Optional[bool] = None
    detection_interval_minutes: Optional[int] = Field(None, ge=1, le=10080)
    fim_verify_interval_minutes: Optional[int] = Field(None, ge=1, le=10080)


class PasswordChange(BaseModel):
    current_password: str
    new_password: str = Field(min_length=8, max_length=128)


class RoleUpdate(BaseModel):
    role: str = Field(pattern="^(administrator|soc_analyst|security_engineer|viewer)$")


TokenResponse.model_rebuild()
