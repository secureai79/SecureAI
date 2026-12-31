"""Workspace scan history endpoint: newest first, open scored counts, tenant isolation."""
import datetime as dt
import os
import sys

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(__file__))
PW = "correct-horse-battery-1"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'history.db'}")
    monkeypatch.setenv("EMAIL_BACKEND", "memory")
    monkeypatch.setenv("REQUIRE_EMAIL_VERIFICATION", "false")
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "false")
    for mod in list(sys.modules):
        if mod.startswith("app"):
            del sys.modules[mod]
    from app.main import app
    with TestClient(app) as c:
        yield c


def signup(client, email, org):
    r = client.post("/auth/signup", json={"email": email, "password": PW, "organization_name": org})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_scan_history_is_workspace_scoped_and_counts_open_scored_findings(client):
    a = signup(client, "owner@example.com", "History Org")
    b = signup(client, "other@example.com", "Other Org")
    repo = client.post(
        "/repositories",
        json={"repo_url": "https://github.com/octo/history-demo"},
        headers=a,
    ).json()

    from app import models
    from app.database import SessionLocal

    with SessionLocal() as db:
        older = models.Scan(
            id="scan_hist_older", repository_id=repo["id"], status="completed",
            score=88, started_at=dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc),
        )
        newer = models.Scan(
            id="scan_hist_newer", repository_id=repo["id"], status="processing",
            started_at=dt.datetime(2026, 1, 2, tzinfo=dt.timezone.utc),
        )
        db.add_all([older, newer])
        db.add_all([
            models.Finding(
                id="find_h1", scan_id=older.id, severity="HIGH", category="DATA",
                finding_domain="AI_SAFETY", title="Open high", status="open", scored=True,
            ),
            models.Finding(
                id="find_h2", scan_id=older.id, severity="MEDIUM", category="DATA",
                finding_domain="AI_SAFETY", title="Open medium", status="open", scored=True,
            ),
            models.Finding(
                id="find_h3", scan_id=older.id, severity="CRITICAL", category="DATA",
                finding_domain="AI_SAFETY", title="Resolved critical", status="resolved", scored=True,
            ),
            models.Finding(
                id="find_h4", scan_id=older.id, severity="HIGH", category="DATA",
                finding_domain="AI_SAFETY", title="Unscored lead", status="open", scored=False,
            ),
        ])
        db.commit()

    rows = client.get("/scans", headers=a).json()
    assert [r["id"] for r in rows] == ["scan_hist_newer", "scan_hist_older"]
    newest, older_row = rows
    assert newest["repo_name"] == "history-demo"
    assert newest["findings"] == 0 and newest["high"] == 0
    assert older_row["score"] == 88
    assert older_row["findings"] == 2
    assert older_row["high"] == 1

    assert client.get("/scans", headers=b).json() == []
    assert client.get("/scans?limit=1", headers=a).json()[0]["id"] == "scan_hist_newer"
    assert client.get("/scans?limit=0", headers=a).status_code == 422
    assert client.get("/scans").status_code in (401, 403)
