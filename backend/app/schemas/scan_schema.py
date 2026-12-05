"""
app/schemas/scan_schema.py

Pydantic schemas for the RootTrace POST /scan endpoint, repository scanning,
graph representation, and scan results.
"""

from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field


class RepositoryScanRequest(BaseModel):
    """Payload to initiate a security scan against a public GitHub repository."""
    repository_url: str = Field(
        ...,
        description="Public HTTPS GitHub repository URL (e.g. 'https://github.com/lodash/lodash')",
        examples=["https://github.com/sardevishal/RootTrace"],
    )
    branch: Optional[str] = Field(
        None,
        description="Optional Git branch name (defaults to main/master)",
    )


class EvidenceOut(BaseModel):
    """Verifiable source evidence representation."""
    source: str
    source_record_id: str
    evidence_status: str
    http_status: Optional[int] = None
    source_url: Optional[str] = None
    error_state: Optional[str] = None

    model_config = {"from_attributes": True}


class FindingOut(BaseModel):
    """Structured vulnerability finding with RootTrace deterministic risk and multi-source evidence."""
    id: Optional[int] = None
    canonical_id: str = Field(..., description="Canonical vulnerability identifier (e.g. 'CVE-2021-23337')")
    cve_id: Optional[str] = None
    ghsa_ids: list[str] = Field(default_factory=list)
    osv_ids: list[str] = Field(default_factory=list)
    related_records: list[str] = Field(default_factory=list)
    
    package_name: str
    package_version: str
    ecosystem: str = "npm"
    
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    cvss_severity: Optional[str] = None
    cvss_score_source: Optional[str] = None
    
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    kev_active: bool = False
    kev_date_added: Optional[str] = None
    
    depth: int = Field(..., description="Topological distance d from root")
    dependency_path: list[str] = Field(default_factory=list)
    risk_score: Optional[float] = Field(None, description="R(d,v) composite priority score, None if UNSCORED")
    priority: str = Field(..., description="Priority band: CRITICAL / HIGH / MEDIUM / LOW / UNSCORED")
    policy_decision: str = Field(..., description="Policy action: BLOCK / NOT BLOCKING")
    
    fixed_version: Optional[str] = None
    title: Optional[str] = None
    description: Optional[str] = None
    evidence_records: list[EvidenceOut] = Field(default_factory=list)

    model_config = {"from_attributes": True}


class ScanResponse(BaseModel):
    """Top-level response returned by POST /scan and GET /scan/{id}."""
    scan_id: str
    status: str
    repository_name: Optional[str] = None
    branch: Optional[str] = None
    commit_sha: Optional[str] = None
    package_count: int
    dependency_count: int
    finding_count: int
    findings: list[FindingOut] = Field(default_factory=list)
    created_at: datetime
    completed_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class ScanSummaryOut(BaseModel):
    """Summary representation for listing scans."""
    scan_id: str
    status: str
    repository_name: Optional[str] = None
    branch: Optional[str] = None
    commit_sha: Optional[str] = None
    package_count: int
    dependency_count: int
    finding_count: int
    created_at: datetime
    completed_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class GraphNodeOut(BaseModel):
    """Node in the persisted dependency graph representation."""
    id: str
    name: str
    version: str
    depth: int
    type: str  # "root" | "direct" | "transitive"
    ecosystem: str = "npm"
    vulnerable: bool = False
    cve_id: Optional[str] = None
    cvss_score: Optional[float] = None
    epss_score: Optional[float] = None
    risk_score: Optional[float] = None
    risk_priority: Optional[str] = None
    is_kev: bool = False
    in_active_trail: bool = False


class GraphEdgeOut(BaseModel):
    """Directed edge in the dependency graph."""
    id: str
    from_node: str = Field(..., alias="from")
    to_node: str = Field(..., alias="to")
    relationship_type: str = "direct"
    is_active_trail: bool = False

    model_config = {"populate_by_name": True}


class ScanGraphResponse(BaseModel):
    """Graph response for GET /scan/{scan_id}/graph."""
    scan_id: str
    repository_name: Optional[str] = None
    root_node_id: str
    nodes: list[GraphNodeOut] = Field(default_factory=list)
    edges: list[GraphEdgeOut] = Field(default_factory=list)

    model_config = {"populate_by_name": True}
