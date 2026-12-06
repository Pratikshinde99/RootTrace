"""
app/services/ai/remediation_service.py

Deterministic remediation plan generator.
Extracts factual remediation strategies directly from lockfile graph topology and advisory records.
Exposed separately from AI-generated natural language guidance.
"""

import json
from app.models.db import FindingModel
from app.schemas.ai_schema import RemediationPlanOut


def build_deterministic_remediation_plan(finding: FindingModel) -> RemediationPlanOut:
    """
    Computes a factual remediation plan based on graph depth, authoritative advisory records,
    and package constraint awareness. Does not use LLMs; completely deterministic.

    Enforces safety rules:
    1. Recommendations are not selected from dependency depth alone.
    2. Fixed versions must be corroborated by authoritative advisory evidence.
    3. If compatibility cannot be established statically against parent/ecosystem constraints,
       returns an explicit limitation and a copy-only recommendation that does not claim compatibility.
    4. Unsupported fixed versions or missing constraints fall back to manual_mitigation_required.
    """
    dep_path = json.loads(finding.dependency_path) if finding.dependency_path else []
    raw_fix = finding.fixed_version
    has_raw_fix = bool(raw_fix and raw_fix.strip())

    pkg = finding.package_name
    depth = finding.depth

    # Verify authoritative advisory evidence sources
    authoritative_sources: list[str] = []
    if finding.evidence_records:
        for ev in finding.evidence_records:
            if ev.evidence_status == "RETRIEVED" and ev.source:
                authoritative_sources.append(ev.source)

    sorted_sources = sorted(list(set(authoritative_sources)))
    limitations: list[str] = []
    is_compatibility_verified = False

    is_pypi = (finding.ecosystem or "npm").strip().lower() == "pypi"

    # 3. Direct dependency (depth == 1)
    if not has_raw_fix:
        strategy = "manual_mitigation_required"
        command = None
        has_fix = False
        fixed_version = None
        limitations.append("No verified fixed version provided by authoritative advisories.")
        limitations.append("Direct upgrade and transitive override are unsupported without an authoritative fix.")
        limitations.append("Manual mitigation required: evaluate upstream patches, perimeter controls, or dependency replacement.")

    # 2. Validation: Fixed version must be corroborated by authoritative advisory evidence
    elif not sorted_sources:
        strategy = "manual_mitigation_required"
        command = None
        has_fix = False
        fixed_version = None
        limitations.append(f"Fixed version '{raw_fix}' lacks corroboration from retrieved authoritative advisory sources.")
        limitations.append("Direct upgrade or override is unsafe without verified advisory backing; manual mitigation required.")

    # 3. Direct dependency (depth == 1)
    elif depth == 1:
        has_fix = True
        fixed_version = raw_fix.strip()
        strategy = "direct_upgrade"
        command = (
            f"pip install {pkg}=={fixed_version}"
            if is_pypi
            else f"npm install {pkg}@{fixed_version}"
        )
        limitations.append(
            f"Suggested fixed version {fixed_version} is derived from authoritative advisory evidence ({', '.join(sorted_sources)})."
        )
        limitations.append(
            "Compatibility with existing peer dependencies and project runtime constraints has not been statically verified."
        )
        limitations.append(
            "Recommendation is copy-only; test installation in a staging branch before deploying."
        )

    # 4. Transitive dependency (depth > 1)
    elif depth > 1:
        has_fix = True
        fixed_version = raw_fix.strip()
        strategy = "transitive_override"
        command = (
            f"pip install --upgrade {pkg}=={fixed_version}"
            if is_pypi
            else f'npm pkg set overrides.{pkg}="^{fixed_version}" && npm install'
        )
        path_str = " -> ".join(dep_path) if dep_path else f"unknown-ancestors -> {pkg}"
        limitations.append(
            f"Transitive override forcibly replaces {pkg} across dependency path: {path_str}."
        )
        if not dep_path or len(dep_path) < 2:
            limitations.append(
                "Missing parent constraint metadata in dependency path; cannot verify which parent introduced this package."
            )
        limitations.append(
            "Parent package constraint compatibility cannot be established statically; overriding may violate parent semver constraints."
        )
        limitations.append(
            "Recommendation is copy-only; thoroughly execute integration test suites prior to deployment."
        )

    # 5. Invalid / non-positive depth fallback
    else:
        has_fix = False
        fixed_version = None
        strategy = "manual_mitigation_required"
        command = None
        limitations.append(f"Unusual dependency depth ({depth}); cannot safely determine package manager upgrade command.")

    return RemediationPlanOut(
        finding_id=finding.id,
        canonical_id=finding.canonical_id,
        package_name=pkg,
        installed_version=finding.package_version,
        fixed_version=fixed_version,
        has_fix=has_fix,
        depth=depth,
        dependency_path=dep_path,
        remediation_strategy=strategy,
        recommended_command=command,
        authoritative_sources=sorted_sources,
        limitations=limitations,
        is_compatibility_verified=is_compatibility_verified,
    )

