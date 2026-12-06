"""
app/models/db.py

SQLAlchemy ORM models for RootTrace persistence:
- ScanModel
- PackageModel
- DependencyModel
- FindingModel

Designed for SQLite now and migration-friendly for MySQL/PostgreSQL later.
"""

from datetime import datetime
from sqlalchemy import (
    Column,
    String,
    Integer,
    Float,
    Boolean,
    DateTime,
    ForeignKey,
    Text,
    Index,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship
from app.db.session import Base


class ScanModel(Base):
    """Represents a discrete scan execution against a dependency lockfile."""

    __tablename__ = "scans"

    id = Column(String(36), primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    status = Column(String(32), default="pending", nullable=False, index=True)
    repository_name = Column(String(255), nullable=True, default=None)
    branch = Column(String(255), nullable=True, default=None)
    commit_sha = Column(String(64), nullable=True, default=None)
    
    package_count = Column(Integer, default=0, nullable=False)
    dependency_count = Column(Integer, default=0, nullable=False)
    finding_count = Column(Integer, default=0, nullable=False)

    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    completed_at = Column(DateTime, nullable=True, default=None)

    # Relationships
    user = relationship("UserModel")
    packages = relationship("PackageModel", back_populates="scan", cascade="all, delete-orphan")
    dependencies = relationship("DependencyModel", back_populates="scan", cascade="all, delete-orphan")
    findings = relationship("FindingModel", back_populates="scan", cascade="all, delete-orphan")


class PackageModel(Base):
    """Represents a resolved software package discovered in a scan."""

    __tablename__ = "packages"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(255), nullable=False, index=True)
    version = Column(String(128), nullable=False)
    ecosystem = Column(String(32), default="npm", nullable=False)
    scope = Column(String(128), nullable=True, default=None)
    depth = Column(Integer, default=0, nullable=False, index=True)
    resolved_url = Column(String(512), nullable=True, default=None)
    integrity = Column(String(255), nullable=True, default=None)

    scan = relationship("ScanModel", back_populates="packages")

    __table_args__ = (
        Index("idx_packages_scan_name", "scan_id", "name"),
    )


class DependencyModel(Base):
    """Represents a directed dependency edge (parent -> child) in the dependency graph."""

    __tablename__ = "dependencies"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    parent_name = Column(String(255), nullable=False)
    parent_version = Column(String(128), nullable=True, default=None)
    child_name = Column(String(255), nullable=False)
    child_version = Column(String(128), nullable=True, default=None)
    relationship_type = Column(String(32), default="direct", nullable=False)  # "direct" or "transitive"
    depth = Column(Integer, default=1, nullable=False)

    scan = relationship("ScanModel", back_populates="dependencies")

    __table_args__ = (
        Index("idx_deps_scan_parent_child", "scan_id", "parent_name", "child_name"),
    )


class FindingModel(Base):
    """Represents a correlated vulnerability finding with RootTrace deterministic risk."""

    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    canonical_id = Column(String(64), nullable=False, index=True)  # CVE-YYYY-NNNN or GHSA-...
    package_name = Column(String(255), nullable=False, index=True)
    package_version = Column(String(128), nullable=False)
    ecosystem = Column(String(32), default="npm", nullable=False)
    
    cve_id = Column(String(64), nullable=True, default=None, index=True)
    ghsa_ids = Column(Text, nullable=True, default="[]")  # JSON list
    osv_ids = Column(Text, nullable=True, default="[]")   # JSON list
    related_records = Column(Text, nullable=True, default="[]")  # JSON list
    
    affected_range = Column(String(255), nullable=True, default=None)
    cvss_score = Column(Float, nullable=True, default=None)
    cvss_vector = Column(String(128), nullable=True, default=None)
    cvss_severity = Column(String(32), nullable=True, default=None)
    cvss_score_source = Column(String(32), nullable=True, default=None)  # e.g. "NVD" or "OSV"
    
    epss_score = Column(Float, nullable=True, default=None)
    epss_percentile = Column(Float, nullable=True, default=None)
    kev_active = Column(Boolean, default=False, nullable=False)
    kev_date_added = Column(String(64), nullable=True, default=None)
    
    depth = Column(Integer, default=1, nullable=False)
    dependency_path = Column(Text, nullable=True, default="[]")  # JSON list
    risk_score = Column(Float, nullable=True, default=None)  # R(d,v), None if UNSCORED
    priority = Column(String(32), nullable=False, index=True)  # CRITICAL / HIGH / MEDIUM / LOW / UNSCORED
    policy_decision = Column(String(32), nullable=False)  # BLOCK / NOT BLOCKING
    
    fixed_version = Column(String(128), nullable=True, default=None)
    title = Column(String(512), nullable=True, default=None)
    description = Column(Text, nullable=True, default=None)
    
    scan = relationship("ScanModel", back_populates="findings")
    evidence_records = relationship("EvidenceModel", back_populates="finding", cascade="all, delete-orphan")
    ai_guidance = relationship("AiGuidanceModel", back_populates="finding", cascade="all, delete-orphan")

    __table_args__ = (
        Index("idx_findings_scan_priority", "scan_id", "priority"),
        Index("idx_findings_canonical", "scan_id", "canonical_id"),
    )


class EvidenceModel(Base):
    """
    Represents verifiable source evidence for a finding:
    Sources: OSV, NVD, FIRST_EPSS, CISA_KEV.
    """

    __tablename__ = "evidence_records"

    id = Column(Integer, primary_key=True, autoincrement=True)
    finding_id = Column(Integer, ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    source = Column(String(32), nullable=False, index=True)  # OSV / NVD / FIRST_EPSS / CISA_KEV
    source_record_id = Column(String(128), nullable=False)
    evidence_status = Column(String(32), default="RETRIEVED", nullable=False)  # RETRIEVED / CHECKED / NOT_FOUND / NOT_LISTED / ERROR / STALE
    
    http_status = Column(Integer, nullable=True, default=None)
    source_url = Column(String(512), nullable=True, default=None)
    raw_payload = Column(Text, nullable=True, default=None)
    normalized_payload = Column(Text, nullable=True, default=None)
    error_state = Column(String(255), nullable=True, default=None)
    
    retrieved_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_modified = Column(String(128), nullable=True, default=None)
    etag = Column(String(128), nullable=True, default=None)

    finding = relationship("FindingModel", back_populates="evidence_records")

    __table_args__ = (
        Index("idx_evidence_finding_source", "finding_id", "source"),
    )


class AdvisoryCacheModel(Base):
    """
    Persistent source-aware cache in SQLite.
    Prevents repeated external network calls and respects rate limits.
    """

    __tablename__ = "advisory_cache"

    id = Column(Integer, primary_key=True, autoincrement=True)
    cache_key = Column(String(255), nullable=False, index=True)
    source = Column(String(32), nullable=False, index=True)  # OSV / NVD / FIRST_EPSS / CISA_KEV
    request_params = Column(Text, nullable=True, default=None)
    response_payload = Column(Text, nullable=True, default=None)
    
    retrieved_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    expires_at = Column(DateTime, nullable=False, index=True)
    
    etag = Column(String(128), nullable=True, default=None)
    last_modified = Column(String(128), nullable=True, default=None)

    __table_args__ = (
        UniqueConstraint("source", "cache_key", name="uq_source_cache_key"),
        Index("idx_cache_source_key", "source", "cache_key"),
    )


class AiGuidanceModel(Base):
    """
    Persisted evidence-grounded AI guidance for a finding.
    Associated with finding_id, evidence_fingerprint, model_id, and prompt_version.
    Enables zero-cost cache hit for identical findings with unchanged evidence.
    """

    __tablename__ = "ai_guidance"

    id = Column(Integer, primary_key=True, autoincrement=True)
    finding_id = Column(Integer, ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    evidence_fingerprint = Column(String(64), nullable=False, index=True)
    model_id = Column(String(64), nullable=False)
    prompt_version = Column(String(32), default="rt-guidance-v1.0", nullable=False)
    status = Column(String(32), nullable=False)  # READY / INSUFFICIENT_EVIDENCE / UNAVAILABLE / ERROR

    summary = Column(Text, nullable=True, default=None)
    technical_explanation = Column(Text, nullable=True, default=None)
    remediation_action = Column(Text, nullable=True, default=None)
    fixed_version_supported = Column(Boolean, default=False, nullable=False)
    target_version = Column(String(128), nullable=True, default=None)
    remediation_command = Column(String(512), nullable=True, default=None)
    evidence_refs_json = Column(Text, nullable=True, default="[]")
    limitations_json = Column(Text, nullable=True, default="[]")

    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    finding = relationship("FindingModel", back_populates="ai_guidance")

    __table_args__ = (
        Index("idx_guidance_finding_fingerprint", "finding_id", "evidence_fingerprint"),
    )


class UserModel(Base):
    """Represents an authenticated RootTrace user (local email/password or Google/GitHub OAuth)."""

    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    full_name = Column(String(255), nullable=True, default=None)
    password_hash = Column(String(255), nullable=True, default=None)
    auth_provider = Column(String(32), default="local", nullable=False)  # "local" | "google" | "github"
    provider_user_id = Column(String(255), nullable=True, default=None, index=True)
    avatar_url = Column(String(500), nullable=True, default=None)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_login_at = Column(DateTime, nullable=True, default=None)

