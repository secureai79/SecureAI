import datetime as dt
import re

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session

from .. import models, schemas, auth, quota
from ..database import get_db
from ..scanner import risk_engine, scan_service, fix_generator, report_generator, ai_assist

router = APIRouter(tags=["scans"])


def _get_owned_scan(scan_id: str, db: Session, user: models.User) -> models.Scan:
    scan = (
        db.query(models.Scan)
        .join(models.Repository, models.Scan.repository_id == models.Repository.id)
        .filter(models.Scan.id == scan_id, models.Repository.organization_id == user.organization_id)
        .first()
    )
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@router.get("/scans", response_model=list[schemas.ScanSummaryOut])
def list_scans(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    user: models.User = Depends(auth.get_current_user),
):
    """Workspace-wide scan history in one request, newest first.

    The history page previously rebuilt this by fetching every repository and
    then every scan and then every finding set (N+1 requests, capped at 20
    scans). Counting open scored findings here keeps it fast and consistent
    across devices.
    """
    rows = (
        db.query(models.Scan, models.Repository)
        .join(models.Repository, models.Scan.repository_id == models.Repository.id)
        .filter(models.Repository.organization_id == user.organization_id)
        .order_by(models.Scan.started_at.desc(), models.Scan.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    ids = [scan.id for scan, _ in rows]
    open_counts = {}
    high_counts = {}
    if ids:
        base = db.query(models.Finding.scan_id, func.count(models.Finding.id)).filter(
            models.Finding.scan_id.in_(ids),
            models.Finding.scored.is_(True),
            models.Finding.status != "resolved",
        )
        open_counts = dict(base.group_by(models.Finding.scan_id).all())
        high_counts = dict(
            base.filter(models.Finding.severity.in_(["CRITICAL", "HIGH"]))
            .group_by(models.Finding.scan_id)
            .all()
        )
    return [
        schemas.ScanSummaryOut(
            id=scan.id,
            repository_id=repo.id,
            repo_name=repo.repo_name,
            repo_url=repo.repo_url,
            status=scan.status,
            started_at=scan.started_at,
            finished_at=scan.finished_at,
            score=scan.score,
            error=scan.error,
            findings=int(open_counts.get(scan.id, 0)),
            high=int(high_counts.get(scan.id, 0)),
        )
        for scan, repo in rows
    ]


@router.get("/scans/{scan_id}", response_model=schemas.ScanOut)
def get_scan(scan_id: str, db: Session = Depends(get_db), user: models.User = Depends(auth.get_current_user)):
    return _get_owned_scan(scan_id, db, user)


@router.post("/scans/{scan_id}/cancel")
def cancel_scan(scan_id: str, db: Session = Depends(get_db), user: models.User = Depends(auth.get_current_user)):
    """Cancel a scan that has not started yet. Running scans cannot be interrupted safely."""
    scan = _get_owned_scan(scan_id, db, user)
    if scan.status != "queued":
        raise HTTPException(status_code=409, detail=f"Only queued scans can be cancelled (this one is {scan.status}).")
    scan.status = "failed"
    scan.error = "Cancelled by user."
    scan.finished_at = dt.datetime.now(dt.timezone.utc)
    db.commit()
    return {"cancelled": True, "scan_id": scan.id}


@router.get("/scans/{scan_id}/report.pdf")
def download_scan_report(scan_id: str, db: Session = Depends(get_db), user: models.User = Depends(auth.get_current_user)):
    """Generate a customer-facing PDF report for a completed scan."""
    scan = _get_owned_scan(scan_id, db, user)
    if scan.status != "completed":
        raise HTTPException(status_code=409, detail="A PDF report is available only for completed scans")

    repository = db.query(models.Repository).filter(models.Repository.id == scan.repository_id).first()
    findings = (
        db.query(models.Finding)
        .filter(models.Finding.scan_id == scan.id)
        .order_by(models.Finding.severity.desc(), models.Finding.file_path.asc())
        .all()
    )
    score_result = risk_engine.calculate_score([
        {"severity": f.severity, "status": f.status, "scored": f.scored}
        for f in findings
    ])
    regression = scan_service.compute_regression(db, scan)
    pdf = report_generator.build_scan_report_pdf(repository, scan, findings, score_result, regression)
    filename = re.sub(r"[^A-Za-z0-9._-]+", "-", repository.repo_name or scan.id)
    filename = f"ai-safety-report-{filename}.pdf"
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/scans/{scan_id}/findings", response_model=list[schemas.FindingOut])
def get_scan_findings(scan_id: str, db: Session = Depends(get_db), user: models.User = Depends(auth.get_current_user)):
    scan = _get_owned_scan(scan_id, db, user)
    return (
        db.query(models.Finding)
        .filter(models.Finding.scan_id == scan.id)
        .order_by(models.Finding.severity.desc())
        .all()
    )

@router.get(
    "/scans/{scan_id}/domain-scores",
    response_model=schemas.DomainScoresOut,
)
def scan_domain_scores(
    scan_id: str,
    db: Session = Depends(get_db),
    user: models.User = Depends(auth.get_current_user),
):
    scan = _get_owned_scan(scan_id, db, user)

    findings = (
        db.query(models.Finding)
        .filter(models.Finding.scan_id == scan.id)
        .all()
    )

    finding_dicts = [
        {
            "severity": f.severity,
            "status": f.status,
            "scored": f.scored,
            "finding_domain": f.finding_domain,
        }
        for f in findings
    ]

    overall = risk_engine.calculate_score(finding_dicts)
    domains = risk_engine.calculate_domain_scores(finding_dicts)

    return {
        "overall": overall,
        "ai_safety": domains["ai_safety"],
        "project_security": domains["project_security"],
    }


@router.get("/scans/{scan_id}/potential-score")
def potential_score(scan_id: str, db: Session = Depends(get_db), user: models.User = Depends(auth.get_current_user)):
    """The 'Fix my score' feature: what would the score be if every open
    finding were resolved?

    Per-finding "points" is the exact marginal contribution of resolving
    *that one* finding with everything else held constant -- not a flat
    per-severity value. Under the diminishing-returns/capped scoring model
    (see risk_engine.SEVERITY_SCHEDULE), a flat value would be wrong: e.g.
    if a tier's cap is already being hit, resolving any single finding in
    it might be worth less than its "nominal" severity points, or worth
    zero if the tier cap is still exceeded by the remaining findings.
    """
    scan = _get_owned_scan(scan_id, db, user)
    findings = db.query(models.Finding).filter(models.Finding.scan_id == scan.id).all()
    as_dicts = [{"severity": f.severity, "status": f.status, "scored": f.scored, "id": f.id} for f in findings]

    current = risk_engine.calculate_score(as_dicts)
    hypothetical = risk_engine.calculate_score(
        [{**d, "status": "resolved"} for d in as_dicts]
    )

    fixes = []
    for f in findings:
        if f.status != "open" or not f.scored:
            continue  # unscored findings never had points to give back
        with_this_resolved = [
            {**d, "status": "resolved"} if d["id"] == f.id else d for d in as_dicts
        ]
        marginal_score = risk_engine.calculate_score(with_this_resolved)["score"]
        fixes.append({
            "finding_id": f.id,
            "title": f.title,
            "severity": f.severity,
            "points": marginal_score - current["score"],
        })

    return {
        "current_score": current["score"],
        "potential_score": hypothetical["score"],
        "fixes": sorted(fixes, key=lambda x: -x["points"]),
    }


@router.get("/scans/{scan_id}/regression")
def scan_regression(scan_id: str, db: Session = Depends(get_db), user: models.User = Depends(auth.get_current_user)):
    """Baseline/regression: did this scan introduce new risky capabilities
    compared to the repository's last scan?"""
    scan = _get_owned_scan(scan_id, db, user)
    return scan_service.compute_regression(db, scan)


@router.get("/scans/{scan_id}/graph")
def scan_capability_graph(scan_id: str, db: Session = Depends(get_db), user: models.User = Depends(auth.get_current_user)):
    """Capability graph: Agent -> AI provider -> [AI-generated decision |
    static value] -> dangerous call -> operation, for every finding in this
    scan. Nodes are deduplicated by label (so the graph stays compact when
    the same provider/pattern appears in multiple capabilities), but each
    edge carries a `capability_id` identifying which specific capability it
    belongs to.

    This matters: generic intermediate labels like "AI-generated decision"
    or "static/fixed value" are shared across *unrelated* capabilities on
    purpose (that's what makes the graph compact) — but that means a node
    can have edges from multiple different original chains. Reconstructing
    an end-to-end narrative path by naively following source->target
    adjacency (ignoring which capability an edge came from) can silently
    stitch together fragments of two different capabilities into one false
    combined path -- e.g. wrongly implying a refund function can also send
    email, when in reality that email-sending edge came from a completely
    unrelated support-bot function that merely happens to share the
    generic "AI-generated decision" node. `capability_id` lets a consumer
    group edges back into their real, isolated per-capability chains.
    """
    scan = _get_owned_scan(scan_id, db, user)
    agents = db.query(models.Agent).filter(models.Agent.scan_id == scan.id).all()

    nodes: dict[str, dict] = {}
    edges: list[dict] = []

    def add_node(label: str, node_type: str):
        if label not in nodes:
            nodes[label] = {"id": label, "label": label, "type": node_type}

    for agent in agents:
        add_node(agent.name, "agent")
        for cap in agent.capabilities:
            chain = cap.capability_chain or [agent.name]
            for i, label in enumerate(chain):
                node_type = (
                    "agent" if i == 0 else
                    "ai_provider" if i == 1 else
                    "control" if i == 2 else
                    "call" if i == 3 else
                    "operation"
                )
                add_node(label, node_type)
                if i > 0:
                    edges.append({
                        "source": chain[i - 1], "target": label,
                        "ai_controlled": cap.ai_controlled,
                        "capability_id": cap.id,
                    })

    return {"nodes": list(nodes.values()), "edges": edges}


@router.get("/repositories/{repo_id}/scans", response_model=list[schemas.ScanOut])
def list_repository_scans(repo_id: str, db: Session = Depends(get_db), user: models.User = Depends(auth.get_current_user)):
    repo = db.query(models.Repository).filter(
        models.Repository.id == repo_id, models.Repository.organization_id == user.organization_id,
    ).first()
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    return (
        db.query(models.Scan)
        .filter(models.Scan.repository_id == repo_id)
        .order_by(models.Scan.started_at.desc())
        .all()
    )


@router.delete("/scans/{scan_id}")
def delete_scan(scan_id: str, db: Session = Depends(get_db), user: models.User = Depends(auth.get_current_user)):
    scan = _get_owned_scan(scan_id, db, user)
    db.delete(scan)
    db.commit()
    return {"deleted": True, "scan_id": scan_id}


@router.get("/findings/{finding_id}/fix")
def get_finding_fix(finding_id: str, db: Session = Depends(get_db), user: models.User = Depends(auth.get_current_user)):
    """Priority 6: generate a concrete code patch for a finding (guard-clause
    insertion), not just a text recommendation. Returns a diff for review —
    does not modify anything. See POST /findings/{id}/apply-fix to apply it."""
    finding = _get_owned_finding(finding_id, db, user)
    return fix_generator.generate_fix(finding)


@router.post("/findings/{finding_id}/apply-fix")
def apply_finding_fix(finding_id: str, db: Session = Depends(get_db), user: models.User = Depends(auth.get_current_user)):
    """Apply the generated fix and rescan, so the score visibly improves —
    but only for local/file:// repositories. Applying to a live GitHub repo
    would require GitHub OAuth *write* access (opening a branch + PR),
    which isn't implemented in this MVP; the diff from GET .../fix can still
    be applied manually in that case."""
    finding = _get_owned_finding(finding_id, db, user)
    scan = db.query(models.Scan).filter(models.Scan.id == finding.scan_id).first()
    repository = db.query(models.Repository).filter(models.Repository.id == scan.repository_id).first()

    if not repository.repo_url.startswith("file://"):
        raise HTTPException(
            status_code=400,
            detail="Applying fixes directly to a live GitHub repo isn't supported in this MVP "
                   "(requires GitHub OAuth write access + opening a PR). Use GET "
                   f"/findings/{finding_id}/fix to get the diff and apply it manually.",
        )

    # Applying a fix triggers a full rescan, so it must obey the same scan
    # quotas and global concurrency limit as POST /repositories/{id}/scan.
    quota.check_scan_quota(db, user.organization_id)
    root_dir = repository.repo_url[len("file://"):]
    fix = fix_generator.generate_fix(finding)
    if not fix.get("diff"):
        raise HTTPException(
            status_code=400,
            detail="No automatic patch is available for this finding. Follow the recommendation manually.",
        )

    with quota.ScanSlot():
        try:
            result = fix_generator.apply_fix_to_local_file(root_dir, fix)
        except FileNotFoundError as e:
            raise HTTPException(status_code=400, detail=str(e))

        score_before = risk_engine.calculate_score(
            [{"severity": f.severity, "status": f.status, "scored": f.scored}
             for f in db.query(models.Finding).filter(models.Finding.scan_id == scan.id).all()]
        )["score"]

        # Rescan first. A returned scan may have status="failed" without raising.
        try:
            new_scan = scan_service.run_scan(db, repository)
        except Exception:
            # The source file may already have been modified. Do not claim
            # verification succeeded; leave the finding unresolved.
            raise HTTPException(
                status_code=500,
                detail=(
                    "The fix was written to the local repository, but rescanning "
                    "raised an error. Review the file and rescan manually."
                ),
            )

        if new_scan.status != "completed":
            # The file may already have been modified. Keep the finding unresolved.
            raise HTTPException(
                status_code=500,
                detail=(
                    "The fix was written to the local repository, but verification "
                    "failed. Review the file and retry the scan."
                ),
            )

        # Only update the original finding after a successful rescan.
        finding.status = "resolved"
        db.commit()

    return {
        "applied": result,
        "score_before": score_before,
        "score_after": new_scan.score,
        "rescan_id": new_scan.id,
        "rescan_status": new_scan.status,
    }


# --------------------------------------------------------------------------- AI assistance
# Advisory only: nothing here changes a finding's severity or the Safety Score. See
# scanner/ai_assist.py for the safety model.


class AIFixApplyRequest(BaseModel):
    fix: dict


def _run_ai(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except ai_assist.AIAssistUnavailable as e:
        raise HTTPException(status_code=503, detail=str(e))
    except ai_assist.AIAssistRefused as e:
        raise HTTPException(status_code=422, detail=str(e))
    except FileNotFoundError as e:
        raise HTTPException(status_code=400, detail=str(e))


def _local_repo_root(finding: models.Finding, db: Session) -> tuple[models.Scan, models.Repository, str]:
    scan = db.query(models.Scan).filter(models.Scan.id == finding.scan_id).first()
    repository = db.query(models.Repository).filter(models.Repository.id == scan.repository_id).first()
    if not repository.repo_url.startswith("file://"):
        raise HTTPException(
            status_code=400,
            detail="AI fixes need the source on disk, which only local (file://) repositories provide. "
                   "Hosted repositories are scanned in a temporary workspace and not retained. "
                   "Use the explanation and recommendation for this finding.",
        )
    return scan, repository, repository.repo_url[len("file://"):]


@router.get("/ai/status")
def ai_status(user: models.User = Depends(auth.get_current_user)):
    return {"enabled": ai_assist.ai_assist_enabled()}


@router.post("/findings/{finding_id}/explain")
def explain_finding(finding_id: str, db: Session = Depends(get_db), user: models.User = Depends(auth.get_current_user)):
    """Plain-English explanation of a finding. Sends redacted metadata only, never source code."""
    finding = _get_owned_finding(finding_id, db, user)
    return _run_ai(ai_assist.explain_finding, finding, user.organization_id)


@router.post("/scans/{scan_id}/ai-summary")
def ai_scan_summary(scan_id: str, db: Session = Depends(get_db), user: models.User = Depends(auth.get_current_user)):
    """Executive summary of a scan, written from finding metadata only."""
    scan = _get_owned_scan(scan_id, db, user)
    findings = db.query(models.Finding).filter(models.Finding.scan_id == scan.id).all()
    return _run_ai(ai_assist.summarize_scan, scan.id, scan.score, findings, user.organization_id)


@router.post("/findings/{finding_id}/ai-fix")
def ai_fix_preview(finding_id: str, db: Session = Depends(get_db), user: models.User = Depends(auth.get_current_user)):
    """Generate an AI-written patch for review. Local repositories only. Modifies nothing."""
    finding = _get_owned_finding(finding_id, db, user)
    _, _, root_dir = _local_repo_root(finding, db)
    return _run_ai(ai_assist.propose_fix, finding, root_dir, user.organization_id)


@router.post("/findings/{finding_id}/ai-fix/apply")
def ai_fix_apply(finding_id: str, body: AIFixApplyRequest, db: Session = Depends(get_db),
                 user: models.User = Depends(auth.get_current_user)):
    """Apply a previewed AI patch, rescan, and keep it only if the finding actually improved.

    The patch is re-validated against the file as it is now. If the rescan fails, the finding is
    still present at the same severity, the score drops, or a new serious finding appears, the
    file is restored to exactly what it was.
    """
    finding = _get_owned_finding(finding_id, db, user)
    scan, repository, root_dir = _local_repo_root(finding, db)
    if not finding.line_number:
        raise HTTPException(status_code=422, detail="This finding has no source location to patch.")

    old_findings = db.query(models.Finding).filter(models.Finding.scan_id == scan.id).all()
    old_fingerprints = {f.fingerprint for f in old_findings}
    score_before = risk_engine.calculate_score(
        [{"severity": f.severity, "status": f.status, "scored": f.scored} for f in old_findings]
    )["score"]

    # This endpoint rewrites a file and rescans (twice when it reverts), so
    # enforce the scan quotas/concurrency guard before touching the file.
    quota.check_scan_quota(db, user.organization_id)
    with quota.ScanSlot():
        applied = _run_ai(ai_assist.apply_proposed_fix, root_dir, body.fix, finding.line_number)

        def _revert(reason: str):
            ai_assist.restore_file(applied["target"], applied["original_text"])
            try:  # keep the repository's latest scan consistent with the restored file
                scan_service.run_scan(db, repository)
            except Exception:
                pass
            return {"applied": False, "reverted": True, "reason": reason, "score_before": score_before}

        try:
            new_scan = scan_service.run_scan(db, repository)
        except Exception:
            return _revert("The rescan failed, so the change was reverted.")
        if new_scan.status != "completed":
            return _revert("The rescan did not complete, so the change was reverted.")

        new_findings = db.query(models.Finding).filter(models.Finding.scan_id == new_scan.id).all()
        remaining = [f for f in new_findings if finding.fingerprint and f.fingerprint == finding.fingerprint]
        rank = ai_assist.SEVERITY_RANK
        old_rank = rank.get(str(finding.severity).upper(), 0)
        if not remaining:
            verdict = "removed"
        elif min(rank.get(str(f.severity).upper(), 0) for f in remaining) < old_rank:
            verdict = "downgraded"
        else:
            verdict = "unchanged"

        introduced = [
            f for f in new_findings
            if f.scored and f.fingerprint not in old_fingerprints and rank.get(str(f.severity).upper(), 0) >= 3
        ]
        if verdict == "unchanged":
            return _revert("The rescan still reports this finding at the same severity, so the change was reverted.")
        if introduced:
            return _revert("The change introduced a new high-severity finding, so it was reverted.")
        if new_scan.score is not None and score_before is not None and new_scan.score < score_before:
            return _revert("The Safety Score went down after the change, so it was reverted.")

        finding.status = "resolved"
        db.commit()
        return {
            "applied": True,
            "reverted": False,
            "verdict": verdict,
            "file_path": applied["file_path"],
            "score_before": score_before,
            "score_after": new_scan.score,
            "rescan_id": new_scan.id,
            "rescan_status": new_scan.status,
        }



def _get_owned_finding(finding_id: str, db: Session, user: models.User) -> models.Finding:
    finding = (
        db.query(models.Finding)
        .join(models.Scan, models.Finding.scan_id == models.Scan.id)
        .join(models.Repository, models.Scan.repository_id == models.Repository.id)
        .filter(models.Finding.id == finding_id, models.Repository.organization_id == user.organization_id)
        .first()
    )
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding


@router.patch("/findings/{finding_id}", response_model=schemas.FindingOut)
def update_finding(
    finding_id: str,
    body: schemas.FindingUpdate,
    db: Session = Depends(get_db),
    user: models.User = Depends(auth.get_current_user),
):
    finding = _get_owned_finding(finding_id, db, user)
    finding.status = body.status
    db.commit()

    scan = db.query(models.Scan).filter(models.Scan.id == finding.scan_id).first()
    scan_service.recompute_score(db, scan)

    db.refresh(finding)
    return finding


@router.get("/organizations/{org_id}/score", response_model=schemas.ScoreOut)
def organization_score(org_id: str, db: Session = Depends(get_db), user: models.User = Depends(auth.get_current_user)):
    if org_id != user.organization_id:
        raise HTTPException(status_code=403, detail="Not authorized for this organization")

    latest_scan = (
        db.query(models.Scan)
        .join(models.Repository, models.Scan.repository_id == models.Repository.id)
        .filter(models.Repository.organization_id == org_id, models.Scan.status == "completed")
        .order_by(models.Scan.finished_at.desc())
        .first()
    )
    if not latest_scan:
        raise HTTPException(status_code=404, detail="No completed scans yet")

    findings = db.query(models.Finding).filter(models.Finding.scan_id == latest_scan.id).all()
    result = risk_engine.calculate_score([{"severity": f.severity, "status": f.status, "scored": f.scored} for f in findings])
    return schemas.ScoreOut(**result)
