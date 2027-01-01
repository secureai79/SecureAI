import datetime as dt
from datetime import datetime
from typing import Literal, Optional
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


class SignupRequest(BaseModel):
    email: EmailStr = Field(max_length=254)
    password: str = Field(max_length=1024)
    organization_name: str = Field(min_length=1, max_length=200)

    @field_validator("organization_name")
    @classmethod
    def _organization_name_not_blank(cls, value: str) -> str:
        cleaned = (value or "").strip()
        if not cleaned:
            raise ValueError("Workspace name must not be blank")
        return cleaned


class LoginRequest(BaseModel):
    email: EmailStr = Field(max_length=254)
    password: str = Field(max_length=1024)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    organization_id: str
    user_id: str


class SignupResponse(TokenResponse):
    verification_email_sent: bool = False


class InviteRequest(BaseModel):
    email: EmailStr = Field(max_length=254)
    role: str = Field(default="member", pattern="^(member|admin)$")


class InviteTokenRequest(BaseModel):
    token: str = Field(min_length=20, max_length=100)


class InviteAcceptRequest(BaseModel):
    token: str = Field(min_length=20, max_length=100)
    password: str = Field(max_length=1024)


class SwitchWorkspaceRequest(BaseModel):
    organization_id: str = Field(min_length=3, max_length=100)


class RoleChangeRequest(BaseModel):
    role: str = Field(pattern="^(member|admin)$")


class MfaChallenge(BaseModel):
    mfa_required: bool = True
    mfa_token: str


class Login2FARequest(BaseModel):
    mfa_token: str = Field(min_length=20, max_length=2000)
    code: str = Field(min_length=1, max_length=40)


class TwoFactorPasswordRequest(BaseModel):
    password: str = Field(max_length=1024)


class TwoFactorEnableRequest(BaseModel):
    code: str = Field(min_length=1, max_length=40)


class TwoFactorConfirmRequest(BaseModel):
    password: str = Field(max_length=1024)
    code: str = Field(min_length=1, max_length=40)


class SignupPending(BaseModel):
    """Identical answer for new and already-registered addresses (account-enumeration protection)."""
    check_email: bool = True
    detail: str


class ForgotPasswordRequest(BaseModel):
    email: EmailStr = Field(max_length=254)


class ResetPasswordRequest(BaseModel):
    token: str = Field(min_length=20, max_length=100)
    new_password: str = Field(max_length=1024)


class VerifyEmailRequest(BaseModel):
    token: str = Field(min_length=20, max_length=100)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(max_length=1024)
    new_password: str = Field(max_length=1024)


class RepositoryCreate(BaseModel):
    repo_url: str = Field(min_length=1, max_length=2048)
    repo_name: Optional[str] = Field(default=None, max_length=200)
    provider: str = Field(default="github", min_length=1, max_length=32)


class RepositoryOut(BaseModel):
    id: str
    repo_name: str
    repo_url: str
    provider: str
    last_scanned_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class ScanOut(BaseModel):
    id: str
    repository_id: str
    status: str
    started_at: dt.datetime
    finished_at: Optional[datetime] = None
    score: Optional[int] = None
    error: Optional[str] = None
    coverage: Optional[dict] = None

    model_config = ConfigDict(from_attributes=True)

    @field_validator("coverage", mode="before")
    @classmethod
    def _parse_coverage(cls, value):
        if isinstance(value, str):
            import json
            try:
                parsed = json.loads(value)
            except ValueError:
                return None
            return parsed if isinstance(parsed, dict) else None
        return value


class ScanSummaryOut(BaseModel):
    """One row in the workspace scan history (joined with repository + open finding counts)."""
    id: str
    repository_id: str
    repo_name: str
    repo_url: str
    status: str
    started_at: dt.datetime
    finished_at: Optional[datetime] = None
    score: Optional[int] = None
    error: Optional[str] = None
    findings: int = 0
    high: int = 0


class FindingOut(BaseModel):
    id: str
    scan_id: str
    severity: str
    category: str
    finding_domain: str
    title: str
    description: Optional[str] = None
    evidence: Optional[list] = None
    recommendation: Optional[str] = None
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    confidence: Optional[float] = None
    ai_provider: Optional[str] = None
    capability: Optional[str] = None
    ai_controlled: Optional[bool] = None
    control_confidence: Optional[float] = None
    consequence: Optional[str] = None
    impact_level: Optional[str] = None
    control_status: Optional[str] = None
    capability_chain: Optional[list] = None
    llm_status: Optional[str] = None
    llm_confidence: Optional[float] = None
    llm_ai_connected: Optional[bool] = None
    llm_human_approval_detected: Optional[bool] = None
    llm_limit_detected: Optional[bool] = None
    llm_suggested_false_positive: Optional[bool] = None
    scored: bool = True
    potential_points: Optional[int] = None
    snippet: Optional[str] = None
    status: str

    model_config = ConfigDict(from_attributes=True)


class FindingUpdate(BaseModel):
    status: Literal["open", "resolved", "ignored"]


class ScoreOut(BaseModel):
    score: int
    label: str
    counts: dict
    unscored_count: int = 0
    tier_deductions: dict = {}

class DomainScoresOut(BaseModel):
    overall: ScoreOut
    ai_safety: ScoreOut
    project_security: ScoreOut


class DataDeletionRequest(BaseModel):
    confirmation: str
