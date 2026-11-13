import json

import pytest

from app.scanner import llm_analyzer


def _finding():
    return {
        "capability": "refund", "category": "financial", "file_path": "app.py",
        "snippet": "refund(amount)", "confidence": 0.8, "ai_connected": True,
        "ai_controlled": True, "human_approval_detected": False,
        "limit_detected": False, "severity": "HIGH",
    }


def _enable(monkeypatch, reply=None, error=None):
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    monkeypatch.setattr(llm_analyzer, "external_llm_enabled", lambda: True)

    def fake_chat(payload, timeout=60.0):
        if error:
            raise error
        return {"choices": [{"message": {"content": reply}}]}

    monkeypatch.setattr(llm_analyzer.groq_client, "chat", fake_chat)


GOOD = {"ai_connected": True, "human_approval_detected": True,
        "limit_detected": False, "confidence": 0.9, "false_positive": True}


def test_completed_assessment_is_separate_and_never_changes_static_fields(monkeypatch):
    _enable(monkeypatch, json.dumps(GOOD))
    original = _finding()
    out = llm_analyzer.refine_findings([original])[0]
    assert out["llm_status"] == "completed"
    assert out["llm_confidence"] == 0.9
    assert out["llm_human_approval_detected"] is True
    assert out["llm_suggested_false_positive"] is True
    # Static analysis result untouched, finding not suppressed.
    for key in ("severity", "confidence", "ai_connected", "human_approval_detected", "limit_detected"):
        assert out[key] == original[key]
    assert original == _finding()  # input not mutated


@pytest.mark.parametrize("bad", [
    {**GOOD, "limit_detected": "false"},          # string boolean
    {**GOOD, "confidence": 1.5},                  # out of range
    {**GOOD, "confidence": True},                 # bool is not a number
    {**GOOD, "confidence": "0.9"},
    {k: v for k, v in GOOD.items() if k != "false_positive"},  # missing field
    [1, 2, 3],
])
def test_invalid_model_output_is_marked_failed_and_finding_kept(monkeypatch, bad):
    _enable(monkeypatch, json.dumps(bad))
    out = llm_analyzer.refine_finding(_finding())
    assert out["llm_status"] == "failed"
    assert "llm_confidence" not in out
    assert out["severity"] == "HIGH" and out["confidence"] == 0.8


def test_non_json_and_api_errors_are_failed(monkeypatch):
    _enable(monkeypatch, "not json")
    assert llm_analyzer.refine_finding(_finding())["llm_status"] == "failed"
    _enable(monkeypatch, error=RuntimeError("boom"))
    assert llm_analyzer.refine_finding(_finding())["llm_status"] == "failed"


def test_markdown_fenced_json_is_accepted(monkeypatch):
    _enable(monkeypatch, "```json\n" + json.dumps(GOOD) + "\n```")
    assert llm_analyzer.refine_finding(_finding())["llm_status"] == "completed"


def test_disabled_llm_marks_not_run(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    out = llm_analyzer.refine_findings([_finding()])
    assert out[0]["llm_status"] == "not_run" and out[0]["severity"] == "HIGH"


def test_only_top_findings_are_sent_and_all_are_returned_in_order(monkeypatch):
    _enable(monkeypatch, json.dumps(GOOD))
    monkeypatch.setenv("LLM_TRIAGE_MAX_FINDINGS", "2")
    findings = []
    for i, sev in enumerate(["LOW", "HIGH", "LOW", "CRITICAL", "MEDIUM"]):
        f = _finding(); f["severity"] = sev; f["file_path"] = f"f{i}.py"
        findings.append(f)
    out = llm_analyzer.refine_findings(findings)
    assert [o["file_path"] for o in out] == [f["file_path"] for f in findings]   # same order, none dropped
    assert [o["llm_status"] for o in out] == ["not_run", "completed", "not_run", "completed", "not_run"]


def test_stops_calling_provider_after_repeated_failures(monkeypatch):
    calls = []
    _enable(monkeypatch, error=RuntimeError("429"))
    real = llm_analyzer.groq_client.chat
    monkeypatch.setattr(llm_analyzer.groq_client, "chat", lambda p, timeout=60.0: (calls.append(1), real(p))[1])
    monkeypatch.setenv("LLM_TRIAGE_MAX_FINDINGS", "0")
    out = llm_analyzer.refine_findings([_finding() for _ in range(10)])
    assert len(calls) == llm_analyzer.MAX_CONSECUTIVE_FAILURES
    assert [o["llm_status"] for o in out[:3]] == ["failed"] * 3
    assert all(o["llm_status"] == "not_run" for o in out[3:])
    assert all(o["severity"] == "HIGH" for o in out)


def test_prompt_includes_static_context_and_never_leaks_it_as_instructions(monkeypatch):
    captured = []
    _enable(monkeypatch, json.dumps(GOOD))
    real = llm_analyzer.groq_client.chat
    monkeypatch.setattr(llm_analyzer.groq_client, "chat",
                        lambda p, timeout=60.0: (captured.append(p), real(p))[1])
    f = _finding(); f["ai_provider"] = "OpenAI"; f["ai_controlled"] = True
    llm_analyzer.refine_finding(f)
    user = captured[0]["messages"][1]["content"]
    assert "File imports an AI SDK: yes (OpenAI)" in user
    assert "Data flow from AI output to this call: traced" in user
    g = _finding(); g["ai_controlled"] = None; g.pop("ai_connected")
    llm_analyzer.refine_finding(g)
    assert "unknown (keyword match only)" in captured[1]["messages"][1]["content"]


def test_cap_prefers_traced_ai_flow_and_ai_sdk_files(monkeypatch):
    _enable(monkeypatch, json.dumps(GOOD))
    monkeypatch.setenv("LLM_TRIAGE_MAX_FINDINGS", "2")
    a = _finding(); a.update(severity="HIGH", file_path="plain.py", ai_controlled=False)
    b = _finding(); b.update(severity="LOW", file_path="sdk.py", ai_provider="OpenAI", ai_controlled=False)
    c = _finding(); c.update(severity="LOW", file_path="traced.py", ai_controlled=True)
    out = llm_analyzer.refine_findings([a, b, c])
    assert {o["file_path"]: o["llm_status"] for o in out} == {
        "plain.py": "not_run", "sdk.py": "completed", "traced.py": "completed"}


def test_pdf_triage_line_only_for_completed_assessments():
    from types import SimpleNamespace as NS
    from app.scanner import report_generator as rg
    assert rg._triage_line(NS(llm_status="not_run")) is None
    assert rg._triage_line(NS()) is None
    noise = rg._triage_line(NS(llm_status="completed", llm_ai_connected=False, llm_confidence=0.95))
    assert "no AI link" in noise and "95%" in noise and "finding kept" in noise
    live = rg._triage_line(NS(llm_status="completed", llm_ai_connected=True, llm_human_approval_detected=False,
                              llm_limit_detected=False, llm_confidence=0.9))
    assert "AI-connected: yes" in live and "human approval: no" in live
