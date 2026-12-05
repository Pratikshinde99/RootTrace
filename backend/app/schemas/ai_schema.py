"""
app/schemas/ai_schema.py

Versioned Pydantic schemas for RootTrace Evidence-Grounded AI Guidance and Remediation.
Enforces strict contracts, structured outputs, and ground-truth validation.
"""

from typing import Optional, Literal
from pydantic import BaseModel, Field


class EvidenceReference(BaseModel):
    """Reference to an authoritative source record used in guidance context."""
    source: str = Field(..., description="Advisory source (OSV, NVD, FIRST_EPSS, CISA_KEV)")
    record_id: str = Field(..., description="Specific identifier or record key")
    status: str = Field(..., description="Evidence status (RETRIEVED, NOT_LISTED, ERROR, etc.)")
    detail: Optional[str] = Field(default=None, description="Additional context or URL")


class RemediationStep(BaseModel):
    """Specific evidence-supported remediation recommendations."""
    action: str = Field(..., description="Summary action (e.g. upgrade, pin override, mitigate)")
    fixed_version_supported: bool = Field(default=False, description="True if fix version is backed by evidence")
    target_version: Optional[str] = Field(default=None, description="Target version verified against evidence")
    remediation_command: Optional[str] = Field(default=None, description="Copy-only terminal command if safe")


class AiGuidanceModelOutput(BaseModel):
    """
    Schema-constrained structured output contract requested from OpenAI API.
    Validated strictly against supplied evidence context upon receipt.
    """
    status: Literal["READY", "INSUFFICIENT_EVIDENCE"] = Field(
        ...,
        description="READY if evidence is sufficient to explain and remediate; INSUFFICIENT_EVIDENCE if incomplete."
    )
    summary: str = Field(
        ...,
        description="Concise, 1-2 sentence executive explanation of the vulnerability in context."
    )
    technical_explanation: str = Field(
        ...,
        description="Technical explanation grounded strictly in the provided facts, depth, and dependency path."
    )
    evidence_refs: list[str] = Field(
        default_factory=list,
        description="List of specific record identifiers referenced from the supplied evidence context."
    )
    remediation_action: str = Field(
        ...,
        description="Recommended remediation steps based strictly on available fixed versions and architecture."
    )
    fixed_version_supported: bool = Field(
        default=False,
        description="Set to true only if authoritative advisory evidence supplies a confirmed fixed version."
    )
    target_version: Optional[str] = Field(
        default=None,
        description="The exact fixed version from evidence. MUST NOT be invented or guessed."
    )
    remediation_command: Optional[str] = Field(
        default=None,
        description="Copy-only safe package manager command (e.g. npm install or package override) if verified."
    )
    limitations: list[str] = Field(
        default_factory=list,
        description="Missing information, uncertainty, breaking change risks, or compatibility caveats."
    )


class AiGuidanceResponse(BaseModel):
    """Full API response returned to client for GET and POST guidance endpoints."""
    finding_id: int
    canonical_id: str
    status: Literal["READY", "INSUFFICIENT_EVIDENCE", "UNAVAILABLE", "ERROR"]
    model_id: str
    prompt_version: str
    evidence_fingerprint: str
    summary: Optional[str] = None
    technical_explanation: Optional[str] = None
    evidence_refs: list[str] = Field(default_factory=list)
    remediation: Optional[RemediationStep] = None
    limitations: list[str] = Field(default_factory=list)
    cached: bool = False
    generated_at: str
    message: Optional[str] = None


class RemediationPlanOut(BaseModel):
    """
    Deterministic remediation facts exposed separately from AI interpretation.
    Computed directly from authoritative advisories and graph topology.
    """
    finding_id: int
    canonical_id: str
    package_name: str
    installed_version: str
    fixed_version: Optional[str] = None
    has_fix: bool
    depth: int
    dependency_path: list[str]
    remediation_strategy: str = Field(
        ...,
        description="Strategy: 'direct_upgrade', 'transitive_override', or 'manual_mitigation_required'"
    )
    recommended_command: Optional[str] = None
    authoritative_sources: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(
        default_factory=list,
        description="Explicit limitations regarding package constraints, semver breaking changes, and copy-only status."
    )
    is_compatibility_verified: bool = Field(
        default=False,
        description="Whether compatibility against package/version constraints was established. Defaults to False."
    )
