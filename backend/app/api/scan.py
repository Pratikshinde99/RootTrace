"""
app/api/scan.py

FastAPI router for the RootTrace Core Scan Engine.

Endpoints:
    POST /scan                — Upload package-lock.json and execute real security scan
    POST /scan/repository     — Ingest public GitHub repository and execute real security scan
    GET  /scan/{scan_id}      — Retrieve scan result and findings from SQLite database
    GET  /scan/{scan_id}/graph— Retrieve persisted dependency graph representation
    GET  /scans               — List historical scans
    GET  /findings/{id}       — Retrieve single finding and complete multi-source evidence
    GET  /health              — Root health endpoint for the scan service
"""

import json
from typing import Optional
import anyio
from fastapi import APIRouter, UploadFile, File, Form, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.db.session import get_db, SessionLocal
from app.models.db import ScanModel, FindingModel, PackageModel, DependencyModel, UserModel
from app.services.auth.auth_service import require_current_user
from app.schemas.scan_schema import (
    ScanResponse,
    FindingOut,
    EvidenceOut,
    RepositoryScanRequest,
    ScanSummaryOut,
    ScanGraphResponse,
    GraphNodeOut,
    GraphEdgeOut,
)
from app.services.parser.lockfile_parser import (
    LockfileParseError,
    UnsupportedLockfileError,
    MAX_LOCKFILE_SIZE_BYTES,
)
from app.services.scan.scan_service import ScanPipelineService
from app.services.ingestion.github_ingestion import (
    GitHubIngestionService,
    InvalidRepositoryURLError,
    RepositoryNotFoundError,
    LockfileNotFoundError,
    GitHubRateLimitError,
    IngestionSecurityError,
    GitHubIngestionError,
)
from app.utils.logger import get_logger

logger = get_logger(__name__)

# Starlette status code compatibility (HTTP 422 Unprocessable Content)
HTTP_422_STATUS = getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422)

router = APIRouter(tags=["Scan"])
_pipeline_service = ScanPipelineService()
_github_service = GitHubIngestionService()


def _serialize_finding(f: FindingModel) -> FindingOut:
    ghsa_ids = json.loads(f.ghsa_ids) if f.ghsa_ids else []
    osv_ids = json.loads(f.osv_ids) if f.osv_ids else []
    dep_path = json.loads(f.dependency_path) if f.dependency_path else []
    evidence_outs = [
        EvidenceOut(
            source=ev.source,
            source_record_id=ev.source_record_id,
            evidence_status=ev.evidence_status,
            http_status=ev.http_status,
            source_url=ev.source_url,
            error_state=ev.error_state,
        )
        for ev in f.evidence_records
    ]
    return FindingOut(
        id=f.id,
        canonical_id=f.canonical_id,
        cve_id=f.cve_id,
        ghsa_ids=ghsa_ids,
        osv_ids=osv_ids,
        package_name=f.package_name,
        package_version=f.package_version,
        ecosystem=f.ecosystem,
        cvss_score=f.cvss_score,
        cvss_vector=f.cvss_vector,
        cvss_severity=f.cvss_severity,
        cvss_score_source=f.cvss_score_source,
        epss_score=f.epss_score,
        epss_percentile=f.epss_percentile,
        kev_active=f.kev_active,
        kev_date_added=f.kev_date_added,
        depth=f.depth,
        dependency_path=dep_path,
        risk_score=f.risk_score,
        priority=f.priority,
        policy_decision=f.policy_decision,
        fixed_version=f.fixed_version,
        title=f.title,
        description=f.description,
        evidence_records=evidence_outs,
    )


def _execute_scan_worker(
    content: bytes,
    repository_name: Optional[str] = None,
    branch: Optional[str] = None,
    commit_sha: Optional[str] = None,
    user_id: Optional[int] = None,
    filename: Optional[str] = None,
) -> ScanResponse:
    """
    Executes the synchronous scan pipeline inside a worker thread with a dedicated
    database session opened, used, and closed exclusively within this thread.
    Honors FastAPI dependency overrides (e.g. for isolated test in-memory databases).
    """
    from app.main import app
    get_db_override = app.dependency_overrides.get(get_db)
    if get_db_override is not None:
        db_gen = get_db_override()
        db = next(db_gen)
        try:
            return _pipeline_service.execute_scan(
                content=content,
                db=db,
                repository_name=repository_name,
                branch=branch,
                commit_sha=commit_sha,
                user_id=user_id,
                filename=filename,
            )
        finally:
            try:
                next(db_gen)
            except (StopIteration, Exception):
                pass
    else:
        with SessionLocal() as db:
            return _pipeline_service.execute_scan(
                content=content,
                db=db,
                repository_name=repository_name,
                branch=branch,
                commit_sha=commit_sha,
                user_id=user_id,
                filename=filename,
            )


def _get_owned_scan_or_404(db: Session, scan_id: str, current_user: UserModel) -> ScanModel:
    """Fetch scan by ID, enforcing per-user isolation on user-owned scans."""
    scan_rec = db.query(ScanModel).filter(ScanModel.id == scan_id).first()
    if not scan_rec or (scan_rec.user_id is not None and scan_rec.user_id != current_user.id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan with ID '{scan_id}' not found.",
        )
    return scan_rec


@router.post(
    "/scan",
    response_model=ScanResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload package-lock.json and run security scan",
    description=(
        "Accepts an npm package-lock.json file, constructs the directed dependency graph, "
        "computes shortest-path topological depths, correlates vulnerabilities through the "
        "advisory layer, calculates RootTrace Risk Priority R(d,v), evaluates policy gates, "
        "and persists all artifacts in SQLite."
    ),
)
async def create_scan(
    file: UploadFile = File(..., description="Uploaded package-lock.json lockfile"),
    repository_name: Optional[str] = Form(None, description="Repository name (e.g. 'payment-api')"),
    branch: Optional[str] = Form(None, description="Git branch name (e.g. 'main')"),
    commit_sha: Optional[str] = Form(None, description="Commit SHA"),
    _db: Session = Depends(get_db),
    _current_user: UserModel = Depends(require_current_user),
) -> ScanResponse:
    """POST /scan — Upload package-lock.json (multipart/form-data)"""
    if not file or not file.filename:
        logger.warning("API | POST /scan — Missing file upload")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A package-lock.json file is required for scanning.",
        )

    try:
        content_bytes = await file.read()
    except Exception as exc:
        logger.error("API | Failed reading uploaded file: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Could not read uploaded file content.",
        )

    if len(content_bytes) == 0:
        logger.warning("API | Uploaded file '%s' is empty", file.filename)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded package-lock.json is empty (0 bytes).",
        )

    if len(content_bytes) > MAX_LOCKFILE_SIZE_BYTES:
        logger.warning(
            "API | Uploaded file size %d bytes exceeds %d bytes limit",
            len(content_bytes),
            MAX_LOCKFILE_SIZE_BYTES,
        )
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Uploaded file exceeds maximum size limit of {MAX_LOCKFILE_SIZE_BYTES // (1024 * 1024)}MB.",
        )

    try:
        scan_response = await anyio.to_thread.run_sync(
            _execute_scan_worker,
            content_bytes,
            repository_name,
            branch,
            commit_sha,
            _current_user.id,
            file.filename,
        )
        return scan_response

    except LockfileParseError as exc:
        logger.warning("API | Lockfile parse error: %s", exc)
        raise HTTPException(
            status_code=HTTP_422_STATUS,
            detail=f"Lockfile parse error: {str(exc)}",
        )

    except UnsupportedLockfileError as exc:
        logger.warning("API | Unsupported lockfile error: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported lockfile format: {str(exc)}",
        )

    except Exception as exc:
        logger.exception("API | Unhandled scan failure: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An unexpected error occurred while executing the security scan.",
        )


@router.post(
    "/scan/repository",
    response_model=ScanResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Scan public GitHub repository",
    description=(
        "Securely retrieves the root package-lock.json from a public HTTPS GitHub repository, "
        "validates format, builds the directed graph, queries multi-source intelligence, "
        "calculates RootTrace Risk Priority, and persists results."
    ),
)
async def scan_repository(
    request: RepositoryScanRequest,
    _db: Session = Depends(get_db),
    _current_user: UserModel = Depends(require_current_user),
) -> ScanResponse:
    """POST /scan/repository — Ingest and scan public GitHub repository."""
    # 1. Secure retrieval offloaded to threadpool
    try:
        content_bytes, owner, repo, branch = await anyio.to_thread.run_sync(
            _github_service.fetch_package_lock,
            request.repository_url,
            request.branch,
        )
    except InvalidRepositoryURLError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except RepositoryNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except LockfileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except GitHubRateLimitError as exc:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc))
    except IngestionSecurityError as exc:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail=str(exc))
    except GitHubIngestionError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))
    except Exception as exc:
        logger.error("API | Failed fetching repository '%s': %s", request.repository_url, exc)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed to retrieve repository from GitHub: {str(exc)}",
        )

    # 2. Execute pipeline in worker thread with dedicated session
    repo_name = f"{owner}/{repo}"
    try:
        scan_response = await anyio.to_thread.run_sync(
            _execute_scan_worker,
            content_bytes,
            repo_name,
            branch,
            None,
            _current_user.id,
        )
        return scan_response

    except LockfileParseError as exc:
        logger.warning("API | Lockfile parse error for repo %s: %s", repo_name, exc)
        raise HTTPException(
            status_code=HTTP_422_STATUS,
            detail=f"Lockfile parse error: {str(exc)}",
        )

    except UnsupportedLockfileError as exc:
        logger.warning("API | Unsupported lockfile for repo %s: %s", repo_name, exc)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported lockfile format: {str(exc)}",
        )

    except Exception as exc:
        logger.exception("API | Unhandled scan failure for repo %s: %s", repo_name, exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An unexpected error occurred while executing the security scan.",
        )


@router.get(
    "/scans",
    response_model=list[ScanSummaryOut],
    summary="List historical scans",
    description="Retrieve all previously executed scans ordered by date descending.",
)
def list_scans(
    limit: int = 50,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_current_user),
) -> list[ScanSummaryOut]:
    """GET /scans"""
    scans = (
        db.query(ScanModel)
        .filter(ScanModel.user_id == current_user.id)
        .order_by(ScanModel.created_at.desc())
        .limit(limit)
        .all()
    )
    return [
        ScanSummaryOut(
            scan_id=s.id,
            status=s.status,
            repository_name=s.repository_name,
            branch=s.branch,
            commit_sha=s.commit_sha,
            package_count=s.package_count,
            dependency_count=s.dependency_count,
            finding_count=s.finding_count,
            created_at=s.created_at,
            completed_at=s.completed_at,
        )
        for s in scans
    ]


@router.get(
    "/scan/{scan_id}",
    response_model=ScanResponse,
    summary="Get scan results by ID",
    description="Retrieve a previously executed scan and all associated vulnerability findings.",
)
def get_scan(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_current_user),
) -> ScanResponse:
    """GET /scan/{scan_id}"""
    scan_rec = _get_owned_scan_or_404(db, scan_id, current_user)

    findings_out = [_serialize_finding(f) for f in scan_rec.findings]

    return ScanResponse(
        scan_id=scan_rec.id,
        status=scan_rec.status,
        repository_name=scan_rec.repository_name,
        branch=scan_rec.branch,
        commit_sha=scan_rec.commit_sha,
        package_count=scan_rec.package_count,
        dependency_count=scan_rec.dependency_count,
        finding_count=scan_rec.finding_count,
        findings=findings_out,
        created_at=scan_rec.created_at,
        completed_at=scan_rec.completed_at,
    )


@router.get(
    "/scan/{scan_id}/graph",
    response_model=ScanGraphResponse,
    summary="Get dependency graph for scan",
    description="Retrieve persisted nodes and edges representing the dependency topology.",
)
def get_scan_graph(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_current_user),
) -> ScanGraphResponse:
    """GET /scan/{scan_id}/graph"""
    scan_rec = _get_owned_scan_or_404(db, scan_id, current_user)

    # 1. Map findings by package name
    findings_by_pkg: dict[str, list[FindingModel]] = {}
    for f in scan_rec.findings:
        findings_by_pkg.setdefault(f.package_name, []).append(f)

    # 2. Build root node
    repo_name = scan_rec.repository_name or "root-project"
    root_node_id = f"node-root-{repo_name.replace('/', '-')}"
    root_ecosystem = scan_rec.packages[0].ecosystem if scan_rec.packages else "npm"
    nodes: list[GraphNodeOut] = [
        GraphNodeOut(
            id=root_node_id,
            name=repo_name,
            version=scan_rec.branch or "main",
            depth=0,
            type="root",
            ecosystem=root_ecosystem,
            vulnerable=False,
            in_active_trail=len(scan_rec.findings) > 0,
        )
    ]

    # 3. Build package nodes
    seen_nodes = {root_node_id}
    for pkg in scan_rec.packages:
        node_id = f"node-{pkg.name}"
        if node_id in seen_nodes:
            continue
        seen_nodes.add(node_id)

        pkg_findings = findings_by_pkg.get(pkg.name, [])
        is_vuln = len(pkg_findings) > 0
        top_f = max(pkg_findings, key=lambda x: (x.risk_score or 0.0)) if is_vuln else None

        nodes.append(
            GraphNodeOut(
                id=node_id,
                name=pkg.name,
                version=pkg.version,
                depth=pkg.depth,
                type="direct" if pkg.depth == 1 else "transitive",
                ecosystem=pkg.ecosystem,
                vulnerable=is_vuln,
                cve_id=top_f.canonical_id if top_f else None,
                cvss_score=top_f.cvss_score if top_f else None,
                epss_score=top_f.epss_score if top_f else None,
                risk_score=top_f.risk_score if top_f else None,
                risk_priority=top_f.priority.capitalize() if top_f else None,
                is_kev=top_f.kev_active if top_f else False,
                in_active_trail=is_vuln,
            )
        )

    # 4. Build edges
    edges: list[GraphEdgeOut] = []
    seen_edges = set()
    for dep in scan_rec.dependencies:
        # Determine from_node: if parent matches root or depth is 1, link from root node
        if dep.parent_name in (repo_name, "root", scan_rec.repository_name) or dep.depth == 1:
            from_node = root_node_id
        else:
            from_node = f"node-{dep.parent_name}"

        to_node = f"node-{dep.child_name}"
        edge_key = (from_node, to_node)
        if edge_key in seen_edges:
            continue
        seen_edges.add(edge_key)

        is_child_vuln = dep.child_name in findings_by_pkg
        edges.append(
            GraphEdgeOut(
                id=f"edge-{dep.parent_name}-{dep.child_name}",
                from_node=from_node,
                to_node=to_node,
                relationship_type=dep.relationship_type,
                is_active_trail=is_child_vuln,
            )
        )

    return ScanGraphResponse(
        scan_id=scan_rec.id,
        repository_name=scan_rec.repository_name,
        root_node_id=root_node_id,
        nodes=nodes,
        edges=edges,
    )


@router.get(
    "/findings/{finding_id}",
    response_model=FindingOut,
    summary="Get individual finding by ID with all evidence records",
    description="Retrieve a single finding and its complete multi-source evidence dossier.",
)
def get_finding(
    finding_id: int,
    db: Session = Depends(get_db),
    current_user: UserModel = Depends(require_current_user),
) -> FindingOut:
    """GET /findings/{finding_id}"""
    finding = db.query(FindingModel).filter(FindingModel.id == finding_id).first()
    if not finding or (
        finding.scan and finding.scan.user_id is not None and finding.scan.user_id != current_user.id
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding with ID '{finding_id}' not found.",
        )
    return _serialize_finding(finding)


@router.get(
    "/health",
    summary="Global Health Check",
    description="Confirm the RootTrace API backend and database readiness.",
)
def health(db: Session = Depends(get_db)) -> dict:
    """GET /health"""
    return {
        "project": "RootTrace",
        "status": "ok",
        "database": "sqlite",
        "phase": 5,
    }
