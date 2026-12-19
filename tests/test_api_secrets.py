from pathlib import Path

from reposentinel.api_secrets import scan_api_secrets
from reposentinel.scanner import scan


def test_detects_provider_shaped_api_keys_without_exposing_values(tmp_path: Path):
    token = "sk-proj-" + "A1b2C3d4E5f6G7h8J9k0LmN1"
    source = tmp_path / "src" / "client.ts"
    source.parent.mkdir()
    source.write_text(f'const apiKey = "{token}";\n', encoding="utf-8")

    findings = scan_api_secrets(tmp_path)

    assert len(findings) == 1
    assert findings[0].check == "api-secrets"
    assert findings[0].severity == "high"
    assert findings[0].path == "src/client.ts"
    assert findings[0].line == 1
    assert "openai-api-key" in findings[0].rule_id
    assert token not in findings[0].title
    assert token not in findings[0].message


def test_detects_generic_high_entropy_credential_assignments(tmp_path: Path):
    token = "Q7mP9xL2" + "vR8nK4wT6yH3cB5d"
    (tmp_path / "settings.py").write_text(
        f'PAYMENT_API_KEY = "{token}"\n', encoding="utf-8"
    )

    findings = scan_api_secrets(tmp_path)

    assert len(findings) == 1
    assert findings[0].rule_id == "api-secret/credential-assignment/payment-api-key"
    assert token not in findings[0].message


def test_ignores_common_environment_placeholders(tmp_path: Path):
    (tmp_path / ".env.example").write_text(
        'OPENAI_API_KEY="your_api_key_here"\nAPI_TOKEN="replace_me"\n',
        encoding="utf-8",
    )

    assert scan_api_secrets(tmp_path) == []


def test_skips_generated_dependency_directories(tmp_path: Path):
    generated = tmp_path / "node_modules" / "demo"
    generated.mkdir(parents=True)
    token = "sk-proj-" + "A1b2C3d4E5f6G7h8J9k0LmN1"
    (generated / "bundle.js").write_text(token, encoding="utf-8")

    assert scan_api_secrets(tmp_path) == []


def test_scans_environment_and_frontend_files(tmp_path: Path):
    token = "ghp_" + "A1b2C3d4E5f6G7h8J9k0LmN1"
    (tmp_path / ".env").write_text(f"GITHUB_TOKEN={token}\n", encoding="utf-8")
    (tmp_path / "public").mkdir()
    (tmp_path / "public" / "config.js").write_text(
        f'window.config = {{ token: "{token}" }};\n', encoding="utf-8"
    )

    findings = scan_api_secrets(tmp_path)

    assert len(findings) == 2
    assert {finding.path for finding in findings} == {".env", "public/config.js"}
    assert all(token not in finding.message for finding in findings)



def test_api_secret_check_runs_in_quick_scan_mode(tmp_path: Path):
    token = "sk-proj-" + "A1b2C3d4E5f6G7h8J9k0LmN1"
    (tmp_path / "app.js").write_text(f'const key = "{token}";\n', encoding="utf-8")

    result = scan(tmp_path, local_only=True)

    assert result.checks["api-secrets"] == "completed"
    assert any(finding.check == "api-secrets" for finding in result.findings)



def test_detects_anthropic_provider_key_with_provider_specific_rule(tmp_path: Path):
    token = "sk-ant-api03-" + "A1b2C3d4E5f6G7h8J9k0LmN1"
    (tmp_path / "server.py").write_text(f'ANTHROPIC_API_KEY = "{token}"\n', encoding="utf-8")

    findings = scan_api_secrets(tmp_path)

    assert len(findings) == 1
    assert findings[0].rule_id == "api-secret/anthropic-api-key"
    assert token not in findings[0].message


def test_detects_jwt_and_service_role_secret_assignments(tmp_path: Path):
    token = "Q7mP9xL2" + "vR8nK4wT6yH3cB5d"
    (tmp_path / "config.ts").write_text(
        f'JWT_SECRET = "{token}"\nSUPABASE_SERVICE_ROLE_KEY = "{token}"\n',
        encoding="utf-8",
    )

    findings = scan_api_secrets(tmp_path)

    assert len(findings) == 2
    assert all(token not in finding.message for finding in findings)

def test_detects_multiple_credentials_on_one_line(tmp_path: Path):
    token = "Q7mP9xL2" + "vR8nK4wT6yH3cB5d"
    (tmp_path / "config.js").write_text(
        f'API_KEY = "{token}"; JWT_SECRET = "{token}"; AWS_SECRET_ACCESS_KEY = "{token}"', encoding="utf-8"
    )

    findings = scan_api_secrets(tmp_path)

    assert len(findings) == 3
    assert {finding.rule_id for finding in findings} == {
        "api-secret/credential-assignment/api-key",
        "api-secret/credential-assignment/jwt-secret",
        "api-secret/credential-assignment/aws-secret-access-key",
    }
    assert all(token not in finding.message for finding in findings)

def test_detects_additional_provider_tokens_and_redacts_values(tmp_path: Path):
    tokens = [
        "glpat-" + "A1b2C3d4E5f6G7h8J9k0LmN1",
        "shpat_" + "A1b2C3d4E5f6G7h8J9k0LmN1",
        "GOCSPX-" + "A1b2C3d4E5f6G7h8J9k0LmN1",
        "npm_" + "A1b2C3d4E5f6G7h8J9k0LmN1A2b3C4d5",
    ]
    (tmp_path / "tokens.txt").write_text("\n".join(tokens), encoding="utf-8")

    findings = scan_api_secrets(tmp_path)

    assert len(findings) == len(tokens)
    assert {finding.rule_id for finding in findings} == {
        "api-secret/gitlab-personal-access-token",
        "api-secret/shopify-access-token",
        "api-secret/google-oauth-client-secret",
        "api-secret/npm-access-token",
    }
    assert all(token not in finding.message for token in tokens for finding in findings)


def test_detects_compact_jwt_without_disclosing_token(tmp_path: Path):
    token = (
        "eyJhbGciOiJIUzI1NiJ9"
        ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"
        ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    (tmp_path / "config.json").write_text(
        '{"session": "' + token + '"}\n', encoding="utf-8"
    )

    findings = scan_api_secrets(tmp_path)

    assert len(findings) == 1
    assert findings[0].rule_id == "api-secret/jwt-token"
    assert token not in findings[0].message


def test_detects_private_key_pem_marker_without_reading_key_material(tmp_path: Path):
    marker = "-----BEGIN " + "PRIVATE KEY-----"
    (tmp_path / "private.pem").write_text(
        marker + "\nREDACTED_TEST_MATERIAL\n", encoding="utf-8"
    )

    findings = scan_api_secrets(tmp_path)

    assert len(findings) == 1
    assert findings[0].rule_id == "api-secret/pem-private-key"
    assert marker not in findings[0].message

def test_ignores_token_variables_and_cancel_token_factory_calls(tmp_path: Path):
    (tmp_path / "cancel.ts").write_text(
        "const token = createCancelToken();\n"
        "const token = cancelTokenForWorkspace;\n"
        "token.cancel();\n",
        encoding="utf-8",
    )

    assert scan_api_secrets(tmp_path) == []


def test_ignores_known_non_secret_test_fixture_values(tmp_path: Path):
    (tmp_path / "fixtures.ts").write_text(
        "const secret = 'STARTER-KEY-VALUE';\n"
        "const secret = 'STARTER-SECRET-VALUE';\n"
        "const token = 'sk-from-the-users-shell';\n",
        encoding="utf-8",
    )

    assert scan_api_secrets(tmp_path) == []


def test_detects_unquoted_environment_credentials(tmp_path: Path):
    token = "Q7mP9xL2" + "vR8nK4wT6yH3cB5dZ9"
    (tmp_path / ".env").write_text(f"PAYMENT_API_KEY={token}\n", encoding="utf-8")

    findings = scan_api_secrets(tmp_path)

    assert len(findings) == 1
    assert findings[0].rule_id == "api-secret/credential-assignment/payment-api-key"
    assert token not in findings[0].message

def test_ignores_low_entropy_provider_shaped_placeholder(tmp_path: Path):
    (tmp_path / "access.test.ts").write_text(
        "const token = 'ghp_12345678901234567890';\\n",
        encoding="utf-8",
    )

    assert scan_api_secrets(tmp_path) == []
