"""
app/tests/test_python_lockfiles.py

Tests for Python dependency lockfile scanning:
- pip requirements.txt parser
- Poetry poetry.lock TOML parser & transitive dependency graph depth
- Auto-dispatch parser
- GitHub tarball extraction fallback for poetry.lock / requirements.txt
- End-to-end POST /scan, graph PyPI ecosystem, and pip remediation command generation
"""

import io
import tarfile
import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.clients.cisa_kev_client import KEVRecord
from app.clients.epss_client import EPSSRecord
from app.clients.nvd_client import NVDRecord
from app.db.session import Base, get_db
from app.main import app
from app.services.ingestion.github_ingestion import GitHubIngestionService
from app.services.parser.lockfile_parser import (
    LockfileParseError,
    parse_dependency_file,
    parse_poetry_lock,
    parse_requirements_txt,
)


SAMPLE_REQUIREMENTS = """
# Web backend dependencies
-r base.txt
Flask==2.2.2 ; python_version >= "3.10"
requests[security]==2.28.1 # pinned HTTP client
unpinned-pkg>=1.0.0
"""

SAMPLE_POETRY_LOCK = """
[[package]]
name = "fastapi"
version = "0.95.0"
description = "FastAPI framework"

[package.dependencies]
starlette = ">=0.26.1,<0.27.0"

[[package]]
name = "starlette"
version = "0.26.1"
description = "The little ASGI library"

[metadata]
lock-version = "2.0"
python-versions = "^3.10"
"""


def test_parse_requirements_txt_extracts_pinned_pypi_packages():
    res = parse_requirements_txt(SAMPLE_REQUIREMENTS)
    names = {p.name: p for p in res.packages}
    assert set(names.keys()) == {"flask", "requests"}
    assert names["flask"].version == "2.2.2"
    assert names["flask"].ecosystem == "PyPI"
    assert names["requests"].version == "2.28.1"
    assert names["requests"].is_direct is True
    assert len(res.edges) == 2

    with pytest.raises(LockfileParseError):
        parse_requirements_txt("just-unpinned>=1.0.0\n# comment\n")


def test_parse_poetry_lock_builds_direct_and_transitive_graph():
    res = parse_poetry_lock(SAMPLE_POETRY_LOCK)
    pkg_map = {p.name: p for p in res.packages}
    assert set(pkg_map.keys()) == {"fastapi", "starlette"}
    assert pkg_map["fastapi"].ecosystem == "PyPI"
    assert pkg_map["fastapi"].is_direct is True
    assert pkg_map["starlette"].is_direct is False
    assert any(e.parent_name == "fastapi" and e.child_name == "starlette" for e in res.edges)

    with pytest.raises(LockfileParseError):
        parse_poetry_lock("not = [valid toml")


def test_parse_dependency_file_auto_dispatch():
    req = parse_dependency_file(SAMPLE_REQUIREMENTS, filename="requirements.txt")
    assert all(p.ecosystem == "PyPI" for p in req.packages)

    poetry = parse_dependency_file(SAMPLE_POETRY_LOCK, filename=None)
    assert all(p.ecosystem == "PyPI" for p in poetry.packages)
    assert len(poetry.packages) == 2


def test_github_tarball_extracts_poetry_lock_fallback():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        data = SAMPLE_POETRY_LOCK.encode("utf-8")
        info = tarfile.TarInfo(name="py-repo-main/poetry.lock")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    tar_bytes = buf.getvalue()

    def handler(request: httpx.Request):
        if "raw.githubusercontent.com" in str(request.url):
            return httpx.Response(404)
        return httpx.Response(200, content=tar_bytes)

    svc = GitHubIngestionService(client=httpx.Client(transport=httpx.MockTransport(handler)))
    content, owner, repo, branch = svc.fetch_package_lock("https://github.com/py-org/py-repo")
    assert owner == "py-org"
    assert repo == "py-repo"
    assert branch == "main"
    assert b"starlette" in content


def test_scan_python_poetry_lock_end_to_end(tmp_path, monkeypatch):
    from app.api import scan as scan_module

    db_file = tmp_path / "test_pypi.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    def _override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    class _FakeOSV:
        def query(self, package_name: str, version: str, ecosystem: str):
            if ecosystem == "PyPI" and package_name == "starlette" and version == "0.26.1":
                return [
                    {
                        "id": "GHSA-v5gw-mw7f-84px",
                        "aliases": ["CVE-2023-29159"],
                        "summary": "Starlette path traversal via FileResponse",
                        "details": "Crafted requests can expose files.",
                        "severity": [{"type": "CVSS_V3", "score": "7.5"}],
                        "affected": [
                            {
                                "package": {"ecosystem": "PyPI", "name": "starlette"},
                                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "0.27.0"}]}],
                            }
                        ],
                    }
                ]
            return []

    class _FakeNVD:
        def get_cve(self, cve_id: str) -> NVDRecord:
            return NVDRecord(cve_id=cve_id, cvss_score=7.5, cvss_severity="HIGH", evidence_status="RETRIEVED")

    class _FakeEPSS:
        def get_score(self, cve_id: str) -> EPSSRecord:
            return EPSSRecord(cve_id=cve_id, epss_score=0.12, evidence_status="RETRIEVED")

        def get_scores_batch(self, cve_ids: list[str]) -> dict[str, EPSSRecord]:
            return {cid: self.get_score(cid) for cid in cve_ids}

    class _FakeKEV:
        def check_cve(self, cve_id: str) -> KEVRecord:
            return KEVRecord(cve_id=cve_id, kev_active=False, evidence_status="NOT_LISTED")

    monkeypatch.setattr(scan_module._pipeline_service, "_osv_client", _FakeOSV())
    monkeypatch.setattr(scan_module._pipeline_service, "_nvd_client", _FakeNVD())
    monkeypatch.setattr(scan_module._pipeline_service, "_epss_client", _FakeEPSS())
    monkeypatch.setattr(scan_module._pipeline_service, "_kev_client", _FakeKEV())

    prev_db = app.dependency_overrides.get(get_db)
    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as client:
            res = client.post(
                "/scan",
                files={"file": ("poetry.lock", SAMPLE_POETRY_LOCK.encode("utf-8"), "text/plain")},
                data={"repository_name": "py-service"},
            )
            assert res.status_code == 201
            body = res.json()
            assert body["package_count"] == 2
            assert body["finding_count"] == 1
            finding = body["findings"][0]
            assert finding["ecosystem"] == "PyPI"
            assert finding["package_name"] == "starlette"
            assert finding["depth"] == 2
            assert finding["dependency_path"] == ["py-service", "fastapi", "starlette"]

            graph_res = client.get(f"/scan/{body['scan_id']}/graph")
            assert graph_res.status_code == 200
            assert all(n["ecosystem"] == "PyPI" for n in graph_res.json()["nodes"])

            rem_res = client.get(f"/findings/{finding['id']}/remediation-plan")
            assert rem_res.status_code == 200
            assert "pip install --upgrade starlette==0.27.0" in rem_res.json()["recommended_command"]
    finally:
        if prev_db is not None:
            app.dependency_overrides[get_db] = prev_db
        else:
            app.dependency_overrides.pop(get_db, None)
        engine.dispose()
