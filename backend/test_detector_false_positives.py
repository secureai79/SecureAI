from app.scanner.ast_detector import analyze_python_ast
from app.scanner.detectors import detect_dangerous_functions


def test_dom_and_ui_remove_calls_are_not_data_deletion():
    source = """
    overlay.remove();
    old.remove();
    document.removeEventListener("keydown", onKey, true);
    """
    findings = detect_dangerous_functions(source)
    assert not any(f["keyword"] == "remove" for f in findings)


def test_filesystem_remove_remains_detectable():
    findings = detect_dangerous_functions('os.remove("/tmp/example.txt")')
    assert any(f["keyword"] == "remove" and f["object"] == "os" for f in findings)


def test_array_push_is_not_code_push():
    findings = detect_dangerous_functions("candidates.push(answer)")
    assert not any(f["keyword"] == "push" for f in findings)


def test_unknown_terminate_and_deploy_methods_are_not_inferred_as_infrastructure():
    findings = detect_dangerous_functions("workflow.terminate(); swarm.deploy();")
    assert not any(f["keyword"] in {"terminate", "deploy"} for f in findings)


def test_transport_send_and_internal_push_are_not_reported():
    source = """
    buffer.push(value);
    self.queue.push(item);
    websocket.send(frame);
    ws.send(frame);
    self.chat.send(prompt);
    """
    findings = detect_dangerous_functions(source)
    assert not any(f["keyword"] in {"push", "send"} for f in findings)


def test_real_git_push_and_email_send_remain_detectable():
    findings = detect_dangerous_functions('git.push("main"); mailer.send(body)')
    keywords = {(f["keyword"], f["object"]) for f in findings}
    assert ("push", "git") in keywords
    assert ("send", "mailer") in keywords


def test_process_handle_terminate_is_not_infrastructure_action():
    findings = detect_dangerous_functions("proc.terminate(); worker.terminate()")
    assert not any(f["keyword"] == "terminate" for f in findings)

    findings = detect_dangerous_functions("ec2.terminate()")
    assert any(f["keyword"] == "terminate" and f["object"] == "ec2" for f in findings)


def test_ast_ignores_internal_plumbing_but_keeps_consequential_calls():
    src = """
import subprocess

def run(buffer, ws, git, mailer):
    buffer.push("item")
    ws.send("frame")
    git.push("main")
    mailer.send("hello")
"""
    result = analyze_python_ast("plumbing.py", src)
    ops = {(f.operation, f.chain) for f in result.findings}
    assert ("push", "buffer.push") not in ops
    assert ("send", "ws.send") not in ops
    assert ("push", "git.push") in ops
    assert ("send", "mailer.send") in ops


def test_ast_ignores_terminating_own_child_process():
    src = """
import subprocess

def run():
    subprocess.Popen(["sleep", "1"]).terminate()
"""
    result = analyze_python_ast("child.py", src)
    assert not any(f.operation == "terminate" for f in result.findings)
