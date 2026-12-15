import json

from reposentinel.spdx import generate_spdx, write_spdx


def test_spdx_generation_contains_packages_and_purls(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "requests==2.32.3\nFlask>=3.0\n", encoding="utf-8"
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "demo", "version": "1.0.0"},
                "node_modules/lodash": {"version": "4.17.21"},
            },
        }),
        encoding="utf-8",
    )
    document = generate_spdx(tmp_path)
    assert document["spdxVersion"] == "SPDX-2.3"
    assert document["dataLicense"] == "CC0-1.0"
    assert document["SPDXID"] == "SPDXRef-DOCUMENT"
    packages = {item["name"]: item for item in document["packages"]}
    assert packages["requests"]["versionInfo"] == "2.32.3"
    assert packages["requests"]["externalRefs"][0]["referenceLocator"] == "pkg:pypi/requests@2.32.3"
    assert packages["lodash"]["externalRefs"][0]["referenceLocator"] == "pkg:npm/lodash@4.17.21"
    assert document["documentDescribes"] == [item["SPDXID"] for item in document["packages"]]


def test_spdx_writer_creates_parent_directory(tmp_path):
    (tmp_path / "requirements.txt").write_text("idna==3.10\n", encoding="utf-8")
    output = tmp_path / "artifacts" / "sbom.spdx.json"
    assert write_spdx(tmp_path, output) == 1
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["packages"][0]["name"] == "idna"


def test_cli_spdx_option_writes_file_without_external_scanners(tmp_path, monkeypatch):
    import sys

    from reposentinel import cli

    (tmp_path / "requirements.txt").write_text("urllib3==2.2.3\n", encoding="utf-8")
    output = tmp_path / "sbom.spdx.json"
    monkeypatch.setattr(sys, "argv", [
        "reposentinel", "scan", str(tmp_path), "--local-only", "--spdx-output", str(output)
    ])
    assert cli.main() == 0
    assert json.loads(output.read_text(encoding="utf-8"))["spdxVersion"] == "SPDX-2.3"


def test_spdx_includes_pnpm_cargo_and_go_components(tmp_path):
    (tmp_path / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    version: 4.17.21\n",
        encoding="utf-8",
    )
    (tmp_path / "Cargo.lock").write_text(
        'version = 3\n\n[[package]]\nname = "serde"\nversion = "1.0.193"\n',
        encoding="utf-8",
    )
    (tmp_path / "go.sum").write_text(
        "github.com/golang/protobuf v1.5.3 h1:abc\n", encoding="utf-8"
    )
    packages = {item["name"]: item for item in generate_spdx(tmp_path)["packages"]}
    assert packages["lodash"]["externalRefs"][0]["referenceLocator"] == "pkg:npm/lodash@4.17.21"
    assert packages["serde"]["externalRefs"][0]["referenceLocator"] == "pkg:cargo/serde@1.0.193"
    assert packages["github.com/golang/protobuf"]["externalRefs"][0]["referenceLocator"] == (
        "pkg:golang/github.com/golang/protobuf@v1.5.3"
    )
