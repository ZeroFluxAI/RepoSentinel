"""Configuration loading with safe defaults."""

from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 compatibility
    import tomli as tomllib

DEFAULTS = {
    "checks": {
        "local_policy": True,
        "api_secrets": True,
        "appsec_code": True,
        "gitleaks": True,
        "gitleaks_history": True,
        "semgrep": True,
        "pip_audit": True,
        "npm_audit": True,
        "osv_scanner": True,
        "dockerfile_policy": True,
        "kubernetes_policy": True,
        "terraform_policy": True,
        "trivy_image": True,
    },
    "suppressions": [],
    "policy": {
        "reject_write_all_workflow_permissions": True,
        "require_explicit_workflow_permissions": True,
    },
}


def load_config(root: Path, profile: str = "balanced", respect_repository_config: bool = True) -> dict:
    if profile not in {"strict", "balanced", "baseline"}:
        raise ValueError(f"Unknown RepoSentinel policy profile: {profile}")
    config = {section: values.copy() for section, values in DEFAULTS.items()}
    path = root / ".reposentinel.toml"
    if respect_repository_config and path.is_file():
        with path.open("rb") as handle:
            supplied = tomllib.load(handle)
        for section, values in supplied.items():
            if section == "suppressions" and isinstance(values, list):
                config[section] = values
            elif isinstance(values, dict) and section in config:
                config[section].update(values)

    # Strict mode is profile-controlled and cannot be weakened by repository config.
    config["policy"]["strict_mode"] = profile == "strict"
    return config
