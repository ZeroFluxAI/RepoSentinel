from pathlib import Path

from reposentinel.appsec_code import scan_appsec_code
from reposentinel.scanner import scan


def test_detects_interpolated_sql_execution(tmp_path: Path):
    (tmp_path / "db.py").write_text(
        'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n',
        encoding="utf-8",
    )
    findings = scan_appsec_code(tmp_path)
    assert len(findings) == 1
    assert findings[0].rule_id == "appsec/sql-string-interpolation"
    assert findings[0].severity == "high"
    assert findings[0].line == 1


def test_detects_unsafe_html_rendering(tmp_path: Path):
    (tmp_path / "view.jsx").write_text(
        "element.innerHTML = userContent\n"
        "return <div dangerouslySetInnerHTML={{__html: html}} />\n",
        encoding="utf-8",
    )
    findings = scan_appsec_code(tmp_path)
    assert len(findings) == 2
    assert {item.rule_id for item in findings} == {"appsec/unsafe-html-sink"}


def test_detects_shell_execution_and_request_controlled_urls(tmp_path: Path):
    (tmp_path / "server.py").write_text(
        "subprocess.run(command, shell=True)\n"
        "requests.get(request.args['url'])\n",
        encoding="utf-8",
    )
    findings = scan_appsec_code(tmp_path)
    assert {item.rule_id for item in findings} == {
        "appsec/shell-command-execution", "appsec/request-controlled-url"
    }


def test_parameterized_sql_and_static_html_do_not_trigger(tmp_path: Path):
    (tmp_path / "safe.py").write_text(
        'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))\n',
        encoding="utf-8",
    )
    (tmp_path / "safe.js").write_text(
        'element.textContent = userContent\nelement.innerHTML = "<b>fixed</b>";\n',
        encoding="utf-8",
    )
    assert scan_appsec_code(tmp_path) == []


def test_ignores_comments_and_generated_directories(tmp_path: Path):
    generated = tmp_path / "node_modules" / "pkg"
    generated.mkdir(parents=True)
    (generated / "bad.py").write_text(
        'cursor.execute(f"SELECT {value}")\n', encoding="utf-8"
    )
    (tmp_path / "comment.py").write_text(
        '# cursor.execute(f"SELECT {value}")\n', encoding="utf-8"
    )
    assert scan_appsec_code(tmp_path) == []


def test_appsec_check_is_integrated_into_local_scan(tmp_path: Path):
    (tmp_path / "app.py").write_text(
        'os.system(user_input)\n', encoding="utf-8"
    )
    result = scan(tmp_path, local_only=True)
    assert result.checks["appsec-code"] == "completed"
    assert any(item.check == "appsec-code" for item in result.findings)


def test_appsec_check_can_be_disabled(tmp_path: Path):
    (tmp_path / ".reposentinel.toml").write_text(
        "[checks]\nappsec_code = false\n", encoding="utf-8"
    )
    result = scan(tmp_path, local_only=True)
    assert result.checks["appsec-code"] == "skipped: disabled in configuration"
