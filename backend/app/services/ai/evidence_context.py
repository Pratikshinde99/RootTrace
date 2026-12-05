"""
app/services/ai/evidence_context.py

Evidence context assembly for RootTrace on-demand AI guidance.
Constructs a bounded, typed, immutable snapshot from persisted findings and evidence records.
Enforces:
- Finding isolation: only facts from this specific finding are included.
- Prompt injection defense: untrusted advisory text is bounded and explicitly delimited.
- SHA-256 fingerprinting for zero-cost caching and change detection.
"""

import json
import hashlib
from typing import Optional, Any
from pydantic import BaseModel, Field

from app.models.db import FindingModel


MAX_DESCRIPTION_CHARS = 2000


class EvidenceItem(BaseModel):
    """Normalized evidence record included in LLM context."""
    identifier: str
    source: str
    record_id: str
    status: str
    http_status: Optional[int] = None
    url: Optional[str] = None
    error: Optional[str] = None


class EvidenceContext(BaseModel):
    """Bounded, typed evidence context provided to the LLM."""
    finding_id: int
    canonical_id: str
    cve_id: Optional[str] = None
    ghsa_ids: list[str] = Field(default_factory=list)
    osv_ids: list[str] = Field(default_factory=list)

    package_name: str
    installed_version: str
    ecosystem: str
    depth: int
    dependency_path: list[str] = Field(default_factory=list)

    # Risk & Scores
    risk_score: Optional[float] = None
    priority: str
    policy_decision: str

    # Advisory Metrics
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    cvss_severity: Optional[str] = None
    cvss_source: Optional[str] = None

    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None

    kev_active: bool = False
    kev_date_added: Optional[str] = None

    # Advisory Remediation
    affected_range: Optional[str] = None
    fixed_version: Optional[str] = None

    # Untrusted raw advisory text (delimited and truncated)
    title: Optional[str] = None
    bounded_description: Optional[str] = None

    # Supporting Evidence Records
    evidence_records: list[EvidenceItem] = Field(default_factory=list)

    # Context fingerprint (SHA-256)
    fingerprint: str

    def get_allowed_evidence_identifiers(self) -> set[str]:
        """Returns the set of valid evidence identifiers present in this context."""
        allowed = {self.canonical_id}
        if self.cve_id:
            allowed.add(self.cve_id)
        for gid in self.ghsa_ids:
            allowed.add(gid)
        for oid in self.osv_ids:
            allowed.add(oid)
        for ev in self.evidence_records:
            allowed.add(ev.identifier)
            allowed.add(ev.record_id)
            allowed.add(ev.source)
        return allowed


def assemble_evidence_context(finding: FindingModel) -> EvidenceContext:
    """
    Constructs an EvidenceContext from an existing FindingModel and its EvidenceModels.
    Ensures that distinct CVE finding boundaries are strictly preserved.
    """
    ghsa_ids = json.loads(finding.ghsa_ids) if finding.ghsa_ids else []
    osv_ids = json.loads(finding.osv_ids) if finding.osv_ids else []
    dep_path = json.loads(finding.dependency_path) if finding.dependency_path else []

    evidence_items: list[EvidenceItem] = []
    if finding.evidence_records:
        for ev in finding.evidence_records:
            identifier = f"{ev.source}:{ev.source_record_id}"
            evidence_items.append(
                EvidenceItem(
                    identifier=identifier,
                    source=ev.source,
                    record_id=ev.source_record_id,
                    status=ev.evidence_status,
                    http_status=ev.http_status,
                    url=ev.source_url,
                    error=ev.error_state,
                )
            )

    # Untrusted text truncation
    raw_desc = (finding.description or "").strip()
    if len(raw_desc) > MAX_DESCRIPTION_CHARS:
        bounded_desc = raw_desc[:MAX_DESCRIPTION_CHARS] + " [TRUNCATED FOR LENGTH]"
    else:
        bounded_desc = raw_desc or None

    # Compute deterministic fingerprint over immutable security facts
    fingerprint_data = {
        "finding_id": finding.id,
        "canonical_id": finding.canonical_id,
        "package_name": finding.package_name,
        "package_version": finding.package_version,
        "depth": finding.depth,
        "cvss_score": finding.cvss_score,
        "cvss_source": finding.cvss_score_source,
        "epss_score": finding.epss_score,
        "kev_active": finding.kev_active,
        "fixed_version": finding.fixed_version,
        "risk_score": finding.risk_score,
        "priority": finding.priority,
        "evidence_count": len(evidence_items),
        "evidence_sig": sorted([f"{e.source}:{e.record_id}:{e.status}" for e in evidence_items]),
    }
    raw_json = json.dumps(fingerprint_data, sort_keys=True, separators=(",", ":"))
    fingerprint = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()

    return EvidenceContext(
        finding_id=finding.id,
        canonical_id=finding.canonical_id,
        cve_id=finding.cve_id,
        ghsa_ids=ghsa_ids,
        osv_ids=osv_ids,
        package_name=finding.package_name,
        installed_version=finding.package_version,
        ecosystem=finding.ecosystem,
        depth=finding.depth,
        dependency_path=dep_path,
        risk_score=finding.risk_score,
        priority=finding.priority,
        policy_decision=finding.policy_decision,
        cvss_score=finding.cvss_score,
        cvss_vector=finding.cvss_vector,
        cvss_severity=finding.cvss_severity,
        cvss_source=finding.cvss_score_source,
        epss_score=finding.epss_score,
        epss_percentile=finding.epss_percentile,
        kev_active=finding.kev_active,
        kev_date_added=finding.kev_date_added,
        affected_range=finding.affected_range,
        fixed_version=finding.fixed_version,
        title=finding.title,
        bounded_description=bounded_desc,
        evidence_records=evidence_items,
        fingerprint=fingerprint,
    )
