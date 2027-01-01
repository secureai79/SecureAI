"""Security and reliability hardening tests for the API platform.

Covers the controls added in the platform-hardening pass: consistent 401
responses, no-store caching for token-bearing responses, security headers on
error responses, rate limiting of expensive read/apply endpoints, bounded
limiter memory, strict input validation, global scan concurrency for queued
jobs, stale-scan sweeping, safe tar extraction on Python 3.9, and Sentry
payload scrubbing.
"""
import io
import os
import sys
import tarfile
import threading
import time

sys.path.insert(0, os.path.dirname(__file__))

import pytest
from fastapi.testclient import TestClient

PW = "a-very-long-passphrase-1"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'hardening.db'}")
    monkeypatch.setenv("EMAIL_BACKEND", "memory")
    monkeypatch.setenv("REQUIRE_EMAIL_VERIFICATION", "false")
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "false")
    monkeypatch.setenv("ALLOW_LOCAL_REPOS", "true")
    monkeypatch.setenv("ISOLATED_SCAN_PROCESS", "false")
    for mod in list(sys.modules):
        if mod.startswith("app"):
            del sys.modules[mod]
    from app.main import app
    from app.database import init_db
    init_db()
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


def _signup(client, email="hardening@example.com"):
    r = client.post("/auth/signup", json={
        "email": email, "password": PW, "organization_name": "Hardening Org",
    })
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _repo(client, headers, tmp_path):
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir(exist_ok=True)
    r = client.post("/repositories", headers=headers, json={
        "repo_url": f"file://{repo_dir}", "repo_name": "repo",
    })
    assert r.status_code == 200, r.text
    return r.json()["id"]


# ------------------------------------------------------------------ auth responses
def test_missing_credentials_return_401_with_www_authenticate(client):
    r = client.get("/repositories")
    assert r.status_code == 401
    assert r.headers.get("WWW-Authenticate") == "Bearer"


def test_token_responses_are_never_cached(client):
    signup = client.post("/auth/signup", json={
        "email": "cache@example.com", "password": PW, "organization_name": "Cache Org",
    })
    assert signup.status_code == 200
    assert signup.headers["Cache-Control"] == "no-store"

    login = client.post("/auth/login", json={"email": "cache@example.com", "password": PW})
    assert login.status_code == 200
    assert login.headers["Cache-Control"] == "no-store"

    forgot = client.post("/auth/forgot-password", json={"email": "cache@example.com"})
    assert forgot.status_code == 200
    assert forgot.headers["Cache-Control"] == "no-store"


def test_unhandled_500_also_gets_security_headers(client):
    from fastapi import APIRouter
    from app.main import app

    boom = APIRouter()

    @boom.get("/__boom_headers_test")
    def _boom():
        raise RuntimeError("internal detail")

    app.include_router(boom)
    r = client.get("/__boom_headers_test")
    assert r.status_code == 500
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["X-Permitted-Cross-Domain-Policies"] == "none"
    assert r.headers["Cache-Control"] == "no-store"
    assert "internal detail" not in r.text


# ------------------------------------------------------------------ input validation
def test_finding_status_and_repository_inputs_are_validated():
    from pydantic import ValidationError
    from app import schemas

    assert schemas.FindingUpdate(status="resolved").status == "resolved"
    with pytest.raises(ValidationError):
        schemas.FindingUpdate(status="not-a-status")

    with pytest.raises(ValidationError):
        schemas.SignupRequest(email="a@b.com", password="whatever", organization_name="   ")

    with pytest.raises(ValidationError):
        schemas.RepositoryCreate(repo_url="https://github.com/" + "a" * 2100, repo_name="r")

    with pytest.raises(ValidationError):
        schemas.RepositoryCreate(repo_url="https://github.com/a/b", repo_name="n" * 201)


def test_blank_workspace_name_is_rejected_by_api(client):
    r = client.post("/auth/signup", json={
        "email": "blank@example.com", "password": PW, "organization_name": "   ",
    })
    assert r.status_code == 422


# ------------------------------------------------------------------ rate limiting
class _Req:
    def __init__(self, path, method="GET"):
        self.method = method
        self.url = type("U", (), {"path": path})()
        self.headers = {}
        self.client = type("C", (), {"host": "203.0.113.10"})()


def test_rate_limit_covers_report_download_and_apply_fix(monkeypatch):
    from app import rate_limit

    monkeypatch.setenv("RATE_LIMIT_ENABLED", "true")
    assert rate_limit.normalize_path("/scans/scan_abc/report.pdf") == "/scans/{id}/report.pdf"
    assert rate_limit.normalize_path("/findings/find_1/apply-fix") == "/findings/{id}/apply-fix"
    rate_limit.reset_rate_limits()
    try:
        results = [rate_limit.check_rate_limit(_Req("/scans/scan_abc/report.pdf")) for _ in range(11)]
        blocked = [r for r in results if r is not None]
        assert len(blocked) == 1 and blocked[0].status_code == 429
        assert blocked[0].headers["Retry-After"].isdigit()

        results = [rate_limit.check_rate_limit(_Req("/findings/find_1/apply-fix", "POST")) for _ in range(11)]
        assert sum(r is not None for r in results) == 1
    finally:
        rate_limit.reset_rate_limits()


def test_rate_limit_bucket_table_is_hard_capped(monkeypatch):
    from app import rate_limit

    monkeypatch.setenv("RATE_LIMIT_ENABLED", "true")
    monkeypatch.setattr(rate_limit, "_MAX_BUCKETS", 3)
    rate_limit.reset_rate_limits()
    try:
        for i in range(10):
            req = _Req(f"/repositories/repo_{i}/scan", "POST")
            req.client = type("C", (), {"host": f"203.0.113.{i}"})()
            rate_limit.check_rate_limit(req)
        assert len(rate_limit._BUCKETS) <= 3
    finally:
        rate_limit.reset_rate_limits()


# ------------------------------------------------------------------ scan concurrency
def test_global_slot_acquire_release_and_timeout():
    from app import quota

    held = []
    try:
        while quota.acquire_global_slot(0):
            held.append(True)
        assert held
        assert quota.acquire_global_slot(0.01) is False
        quota.release_global_slot()
        held.pop()
        assert quota.acquire_global_slot(0.01) is True
        quota.release_global_slot()
    finally:
        for _ in held:
            quota.release_global_slot()


def test_queued_job_fails_cleanly_when_global_slot_stays_busy(client, tmp_path, monkeypatch):
    from app import jobs, models, quota
    from app.database import SessionLocal

    h = _signup(client)
    rid = _repo(client, h, tmp_path)
    monkeypatch.setenv("MAX_QUEUE_WAIT_SECONDS", "1")

    with SessionLocal() as db:
        scan = models.Scan(repository_id=rid, status="queued")
        db.add(scan)
        db.commit()
        scan_id = scan.id

    held = []
    try:
        while quota.acquire_global_slot(0):
            held.append(True)
        started = time.monotonic()
        jobs.run_scan_job(scan_id)
        assert time.monotonic() - started >= 0.8
    finally:
        for _ in held:
            quota.release_global_slot()

    with SessionLocal() as db:
        done = db.get(models.Scan, scan_id)
        assert done.status == "failed"
        assert "busy too long" in (done.error or "")


def test_queued_job_waits_for_global_slot_before_running(client, tmp_path, monkeypatch):
    from app import jobs, models, quota
    from app.database import SessionLocal

    h = _signup(client, "queued-slot@example.com")
    repo_dir = tmp_path / "queued_repo"
    repo_dir.mkdir()
    (repo_dir / "app.py").write_text("print('hello')\n", encoding="utf-8")
    r = client.post("/repositories", headers=h, json={"repo_url": f"file://{repo_dir}", "repo_name": "queued"})
    assert r.status_code == 200, r.text
    rid = r.json()["id"]
    with SessionLocal() as db:
        scan = models.Scan(repository_id=rid, status="queued")
        db.add(scan)
        db.commit()
        scan_id = scan.id

    monkeypatch.setenv("MAX_QUEUE_WAIT_SECONDS", "10")
    held = []
    worker = None
    try:
        while quota.acquire_global_slot(0):
            held.append(True)
        worker = threading.Thread(target=jobs.run_scan_job, args=(scan_id,))
        worker.start()
        time.sleep(0.3)
        with SessionLocal() as db:
            assert db.get(models.Scan, scan_id).status == "queued"
        quota.release_global_slot()
        held.pop()
        worker.join(timeout=15)
        assert not worker.is_alive()
        with SessionLocal() as db:
            assert db.get(models.Scan, scan_id).status == "completed"
    finally:
        if worker is not None and worker.is_alive():
            quota.release_global_slot()
            if held:
                held.pop()
            worker.join(timeout=15)
        for _ in held:
            quota.release_global_slot()


def test_cancelled_queued_job_does_not_wait_for_a_slot(client, tmp_path, monkeypatch):
    from app import jobs, models, quota
    from app.database import SessionLocal

    h = _signup(client, "cancelled-job@example.com")
    rid = _repo(client, h, tmp_path)
    monkeypatch.setenv("MAX_QUEUE_WAIT_SECONDS", "5")

    with SessionLocal() as db:
        scan = models.Scan(repository_id=rid, status="cancelled")
        db.add(scan)
        db.commit()
        scan_id = scan.id

    held = []
    try:
        while quota.acquire_global_slot(0):
            held.append(True)
        started = time.monotonic()
        jobs.run_scan_job(scan_id)
        elapsed = time.monotonic() - started
    finally:
        for _ in held:
            quota.release_global_slot()

    assert elapsed < 0.5


def test_stale_scan_sweep_expires_only_old_active_scans(client, tmp_path):
    import datetime as dt
    from app import models, quota
    from app.database import SessionLocal

    h = _signup(client)
    rid = _repo(client, h, tmp_path)
    now = dt.datetime.now(dt.timezone.utc)
    with SessionLocal() as db:
        old_processing = models.Scan(repository_id=rid, status="processing", started_at=now - dt.timedelta(hours=2))
        old_queued = models.Scan(repository_id=rid, status="queued", started_at=now - dt.timedelta(hours=2))
        fresh_processing = models.Scan(repository_id=rid, status="processing", started_at=now)
        completed = models.Scan(repository_id=rid, status="completed", started_at=now - dt.timedelta(hours=2))
        db.add_all([old_processing, old_queued, fresh_processing, completed])
        db.commit()
        ids = {
            "old_processing": old_processing.id, "old_queued": old_queued.id,
            "fresh_processing": fresh_processing.id, "completed": completed.id,
        }

    assert quota.expire_all_stale_scans() == 2
    with SessionLocal() as db:
        assert db.get(models.Scan, ids["old_processing"]).status == "failed"
        assert db.get(models.Scan, ids["old_queued"]).status == "failed"
        assert db.get(models.Scan, ids["fresh_processing"]).status == "processing"
        assert db.get(models.Scan, ids["completed"]).status == "completed"


# ------------------------------------------------------------------ Python 3.9 tar safety
def _tar_bytes(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for info, data in entries:
            tar.addfile(info, io.BytesIO(data) if data is not None else None)
    buf.seek(0)
    return buf


def test_safe_tar_extraction_skips_links_and_writes_files(tmp_path):
    from aisafety import scan as cli_scan

    dest = tmp_path / "dest"
    dest.mkdir()
    file_info = tarfile.TarInfo("sub/ok.txt")
    payload = b"ok"
    file_info.size = len(payload)
    link_info = tarfile.TarInfo("link")
    link_info.type = tarfile.SYMTYPE
    link_info.linkname = "/etc/passwd"

    with tarfile.open(fileobj=_tar_bytes([(file_info, payload), (link_info, None)]), mode="r") as tar:
        cli_scan._safe_extract_tar(tar, str(dest))

    assert (dest / "sub" / "ok.txt").read_bytes() == payload
    assert not (dest / "link").exists() and not (dest / "link").is_symlink()


def test_safe_tar_extraction_rejects_path_traversal(tmp_path):
    from aisafety import scan as cli_scan

    dest = tmp_path / "dest"
    dest.mkdir()
    evil = tarfile.TarInfo("../escape.txt")
    payload = b"owned"
    evil.size = len(payload)

    with tarfile.open(fileobj=_tar_bytes([(evil, payload)]), mode="r") as tar:
        with pytest.raises(cli_scan.ScanError):
            cli_scan._safe_extract_tar(tar, str(dest))
    assert not (tmp_path / "escape.txt").exists()


# ------------------------------------------------------------------ observability
def test_sentry_scrubs_extra_and_contexts():
    from app import observability

    event = {
        "extra": {"password": "p", "api_key": "k", "safe": "ok", "nested": {"token": "t", "keep": 1}},
        "contexts": {"auth": {"secret": "s", "user": "u"}},
    }
    out = observability.scrub_event(event)
    assert out["extra"]["password"] == "[removed]"
    assert out["extra"]["api_key"] == "[removed]"
    assert out["extra"]["nested"]["token"] == "[removed]"
    assert out["extra"]["nested"]["keep"] == 1
    assert out["extra"]["safe"] == "ok"
    assert out["contexts"]["auth"]["secret"] == "[removed]"
    assert out["contexts"]["auth"]["user"] == "u"
