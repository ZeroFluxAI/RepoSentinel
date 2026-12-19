import json

import pytest

from reposentinel.sbom import generate_sbom, validate_sbom, write_sbom


def test_generates_cyclonedx_from_python_and_npm_manifests(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "requests==2.32.3\nFlask>=3.0\n# comment\n-r other.txt\n",
        encoding="utf-8",
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "demo-app", "version": "1.0.0"},
                "node_modules/lodash": {"version": "4.17.21"},
                "node_modules/@scope/tool": {"version": "2.0.0"},
            },
        }),
        encoding="utf-8",
    )

    bom = generate_sbom(tmp_path)

    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.5"
    assert bom["serialNumber"].startswith("urn:uuid:")
    by_name = {item["name"]: item for item in bom["components"]}
    assert by_name["requests"]["version"] == "2.32.3"
    assert "version" not in by_name["Flask"]
    assert by_name["lodash"]["purl"] == "pkg:npm/lodash@4.17.21"
    assert by_name["@scope/tool"]["purl"] == "pkg:npm/%40scope/tool@2.0.0"


def test_missing_manifests_produce_valid_empty_inventory(tmp_path):
    bom = generate_sbom(tmp_path)
    assert bom["components"] == []
    assert bom["metadata"]["component"]["type"] == "application"


def test_invalid_npm_lockfile_shape_fails_clearly(tmp_path):
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 1}', encoding="utf-8")
    with pytest.raises(TypeError, match="packages object"):
        generate_sbom(tmp_path)


def test_write_sbom_creates_parent_and_json_file(tmp_path):
    output = tmp_path / "artifacts" / "sbom.cdx.json"
    (tmp_path / "requirements.txt").write_text("idna==3.10\n", encoding="utf-8")
    count = write_sbom(tmp_path, output)
    data = json.loads(output.read_text(encoding="utf-8"))
    assert count == 1
    assert data["components"][0]["name"] == "idna"


def test_cli_sbom_option_writes_file_without_external_scanners(tmp_path, monkeypatch):
    import sys

    from reposentinel import cli

    (tmp_path / "requirements.txt").write_text("urllib3==2.2.3\n", encoding="utf-8")
    output = tmp_path / "sbom.json"
    monkeypatch.setattr(sys, "argv", [
        "reposentinel", "scan", str(tmp_path), "--local-only", "--sbom-output", str(output)
    ])
    assert cli.main() == 0
    assert json.loads(output.read_text(encoding="utf-8"))["bomFormat"] == "CycloneDX"


def test_generated_sbom_passes_official_cyclonedx_15_schema(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.32.3\n", encoding="utf-8")
    validate_sbom(generate_sbom(tmp_path))


def test_sbom_schema_validation_rejects_invalid_component(tmp_path):
    bom = generate_sbom(tmp_path)
    bom["components"] = [{"type": "not-a-valid-component-type", "name": "bad"}]
    with pytest.raises(ValueError, match="failed schema validation"):
        validate_sbom(bom)


def test_sbom_includes_python_project_and_lockfile_ecosystems(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '''
[project]
dependencies = ["packaging>=24.0", "typing-extensions==4.12.2"]

[project.optional-dependencies]
dev = ["ruff>=0.6"]
''',
        encoding="utf-8",
    )
    (tmp_path / "requirements-dev.txt").write_text("pytest==8.3.4\n", encoding="utf-8")
    (tmp_path / "poetry.lock").write_text(
        '''
[[package]]
name = "requests"
version = "2.32.3"
[[package]]
name = "urllib3"
version = "2.2.3"
''',
        encoding="utf-8",
    )
    (tmp_path / "uv.lock").write_text(
        '''
[[package]]
name = "httpx"
version = "0.27.2"
''',
        encoding="utf-8",
    )
    (tmp_path / "Pipfile.lock").write_text(
        json.dumps({
            "default": {"flask": {"version": "==3.0.0"}},
            "develop": {"coverage": {"version": "==7.6.1"}},
        }),
        encoding="utf-8",
    )
    bom = generate_sbom(tmp_path)
    by_name = {item["name"]: item for item in bom["components"]}
    assert by_name["typing-extensions"]["version"] == "4.12.2"
    assert "version" not in by_name["packaging"]
    assert by_name["requests"]["version"] == "2.32.3"
    assert by_name["httpx"]["version"] == "0.27.2"
    assert by_name["flask"]["version"] == "3.0.0"
    assert by_name["coverage"]["version"] == "7.6.1"
    assert by_name["pytest"]["version"] == "8.3.4"
    validate_sbom(bom)


def test_invalid_python_lockfile_shape_fails_clearly(tmp_path):
    (tmp_path / "poetry.lock").write_text('package = "not-an-array"\n', encoding="utf-8")
    with pytest.raises(TypeError, match="package array"):
        generate_sbom(tmp_path)


def test_sbom_includes_pnpm_yarn_cargo_and_go_lockfiles(tmp_path):
    (tmp_path / "pnpm-lock.yaml").write_text(
        """lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-example}\n    version: 4.17.21\n  '@scope/tool@2.0.0':\n    version: 2.0.0\n""",
        encoding="utf-8",
    )
    (tmp_path / "yarn.lock").write_text(
        """__metadata:\n  version: 8\n  cacheKey: 10c0\n\n'left-pad@npm:^1.3.0':\n  version: 1.3.0\n  resolution: 'left-pad@npm:1.3.0'\n\n'@scope/pkg@npm:^2.0.0':\n  version: 2.1.0\n  resolution: '@scope/pkg@npm:2.1.0'\n""",
        encoding="utf-8",
    )
    (tmp_path / "Cargo.lock").write_text(
        """version = 3\n\n[[package]]\nname = "regex"\nversion = "1.10.2"\n\n[[package]]\nname = "serde"\nversion = "1.0.193"\n""",
        encoding="utf-8",
    )
    (tmp_path / "go.sum").write_text(
        "github.com/golang/protobuf v1.5.3 h1:abc\ngithub.com/golang/protobuf v1.5.3/go.mod h1:def\n",
        encoding="utf-8",
    )
    bom = generate_sbom(tmp_path)
    by_name = {item["name"]: item for item in bom["components"]}
    assert by_name["lodash"]["purl"] == "pkg:npm/lodash@4.17.21"
    assert by_name["@scope/tool"]["purl"] == "pkg:npm/%40scope/tool@2.0.0"
    assert by_name["left-pad"]["version"] == "1.3.0"
    assert by_name["@scope/pkg"]["version"] == "2.1.0"
    assert by_name["regex"]["purl"] == "pkg:cargo/regex@1.10.2"
    assert by_name["serde"]["version"] == "1.0.193"
    assert by_name["github.com/golang/protobuf"]["purl"] == "pkg:golang/github.com/golang/protobuf@v1.5.3"
    validate_sbom(bom)


def test_pnpm_legacy_scoped_and_peer_dependency_keys_are_parsed(tmp_path):
    (tmp_path / "pnpm-lock.yaml").write_text(
        """lockfileVersion: '6.0'
packages:
  /@scope/legacy-tool/2.4.1:
    dev: true
  /legacy-package/1.8.0:
    dev: true
  'peer-package@3.2.0(peer@7.0.0)':
    resolution: {integrity: sha512-example}
""",
        encoding="utf-8",
    )
    bom = generate_sbom(tmp_path)
    by_name = {item["name"]: item for item in bom["components"]}
    assert by_name["@scope/legacy-tool"]["version"] == "2.4.1"
    assert by_name["legacy-package"]["version"] == "1.8.0"
    assert by_name["peer-package"]["version"] == "3.2.0"
    validate_sbom(bom)



def test_sbom_includes_bun_lock_packages_and_scoped_names(tmp_path):
    (tmp_path / "bun.lock").write_text(
        """
        {
          // Bun lockfile comment
          "lockfileVersion": 1,
          "workspaces": {
            "": {
              "name": "demo",
              "dependencies": {"react": "^19.0.0",},
            },
          },
          "packages": {
            "react": ["react@19.2.8", "", {"note": "https://example.com/a//b"}, "sha512-example",],
            "@scope/tool": ["@scope/tool@2.1.0", "", {}, "sha512-example",],
            "left-pad": ["left-pad@1.3.0", "", {}, "sha512-example",],
            "alias": ["alias@npm:real-package@1.0.0", "", {}, "sha512-example",],
          },
        }
        """,
        encoding="utf-8",
    )
    bom = generate_sbom(tmp_path)
    by_name = {item["name"]: item for item in bom["components"]}
    assert by_name["react"]["purl"] == "pkg:npm/react@19.2.8"
    assert by_name["@scope/tool"]["purl"] == "pkg:npm/%40scope/tool@2.1.0"
    assert by_name["left-pad"]["version"] == "1.3.0"
    assert "alias@npm:real-package" not in by_name
    validate_sbom(bom)


def test_invalid_bun_lockfile_shape_fails_clearly(tmp_path):
    (tmp_path / "bun.lock").write_text('{"packages": []}', encoding="utf-8")
    with pytest.raises(TypeError, match="packages section"):
        generate_sbom(tmp_path)


def test_sbom_rejects_malformed_pnpm_and_cargo_lockfiles(tmp_path):
    (tmp_path / "pnpm-lock.yaml").write_text("packages: []\n", encoding="utf-8")
    with pytest.raises(TypeError, match="packages section"):
        generate_sbom(tmp_path)
    (tmp_path / "pnpm-lock.yaml").unlink()
    (tmp_path / "Cargo.lock").write_text('package = "not-an-array"\n', encoding="utf-8")
    with pytest.raises(TypeError, match="package array"):
        generate_sbom(tmp_path)
