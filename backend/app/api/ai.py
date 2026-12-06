"""
app/api/ai.py

FastAPI router for Evidence-Grounded AI Guidance and Deterministic Remediation.

Endpoints:
    POST /api/v1/findings/{finding_id}/ai-guidance
    GET  /api/v1/findings/{finding_id}/ai-guidance
    GET  /api/v1/findings/{finding_id}/remediation-plan
    (Also aliased without /api/v1 prefix for backwards consistency)
"""

from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.models.db import FindingModel, UserModel
from app.schemas.ai_schema import AiGuidanceResponse, RemediationPlanOut
from app.services.ai.ai_service import AiGuidanceService
from app.services.ai.remediation_service import build_deterministic_remediation_plan
from app.services.auth.auth_service import require_current_user
from app.utils.logger import get_logger

logger = get_logger(__name__)

router = APIRouter(tags=["AI Guidance"])
_ai_service = AiGuidanceService()


# ── POST /findings/{finding_id}/ai-guidance ──────────────────────────────────
@router.post(
    "/api/v1/findings/{finding_id}/ai-guidance",
    response_model=AiGuidanceResponse,
    summary="Generate On-Demand Evidence-Grounded AI Guidance",
    description="Constructs bounded evidence context from persisted finding and generates schema-validated guidance.",
)
@router.post(
    "/findings/{finding_id}/ai-guidance",
    response_model=AiGuidanceResponse,
    include_in_schema=False,
)
def request_ai_guidance(
    finding_id: int,
    force_refresh: bool = Query(default=False, description="Bypass cache and force model generation"),
    db: Session = Depends(get_db),
    _current_user: UserModel = Depends(require_current_user),
) -> AiGuidanceResponse:
    """POST /api/v1/findings/{finding_id}/ai-guidance"""
    finding = db.query(FindingModel).filter(FindingModel.id == finding_id).first()
    if not finding:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding with ID '{finding_id}' not found.",
        )

    logger.info("API | AI guidance requested for finding %d (force_refresh=%s)", finding_id, force_refresh)
    return _ai_service.generate_guidance(finding, db, force_refresh=force_refresh)


# ── GET /findings/{finding_id}/ai-guidance ───────────────────────────────────
@router.get(
    "/api/v1/findings/{finding_id}/ai-guidance",
    response_model=AiGuidanceResponse,
    summary="Get Persisted AI Guidance",
    description="Retrieves previously generated guidance for a finding without triggering billable model calls.",
)
@router.get(
    "/findings/{finding_id}/ai-guidance",
    response_model=AiGuidanceResponse,
    include_in_schema=False,
)
def get_ai_guidance(
    finding_id: int,
    db: Session = Depends(get_db),
    _current_user: UserModel = Depends(require_current_user),
) -> AiGuidanceResponse:
    """GET /api/v1/findings/{finding_id}/ai-guidance"""
    finding = db.query(FindingModel).filter(FindingModel.id == finding_id).first()
    if not finding:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding with ID '{finding_id}' not found.",
        )

    guidance = _ai_service.get_persisted_guidance(finding_id, db)
    if not guidance:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No AI guidance has been generated yet for finding '{finding_id}'.",
        )
    return guidance


# ── GET /findings/{finding_id}/remediation-plan ──────────────────────────────
@router.get(
    "/api/v1/findings/{finding_id}/remediation-plan",
    response_model=RemediationPlanOut,
    summary="Get Deterministic Remediation Plan",
    description="Returns deterministic, factual remediation facts directly from graph topology and advisory records.",
)
@router.get(
    "/findings/{finding_id}/remediation-plan",
    response_model=RemediationPlanOut,
    include_in_schema=False,
)
def get_remediation_plan(
    finding_id: int,
    db: Session = Depends(get_db),
    _current_user: UserModel = Depends(require_current_user),
) -> RemediationPlanOut:
    """GET /api/v1/findings/{finding_id}/remediation-plan"""
    finding = db.query(FindingModel).filter(FindingModel.id == finding_id).first()
    if not finding:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding with ID '{finding_id}' not found.",
        )

    return build_deterministic_remediation_plan(finding)
