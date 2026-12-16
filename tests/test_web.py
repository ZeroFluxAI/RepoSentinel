from pathlib import Path

import pytest

from reposentinel import web


def test_safe_target_accepts_existing_absolute_directory(tmp_path):
    assert web._safe_target(str(tmp_path)) == tmp_path.resolve()


@pytest.mark.parametrize("value", ["", "   ", None, 42, "relative/project"])
def test_safe_target_rejects_missing_or_relative_paths(value):
    with pytest.raises(ValueError):
        web._safe_target(value)


def test_safe_target_rejects_file_path(tmp_path):
    target = tmp_path / "README.md"
    target.write_text("hello", encoding="utf-8")
    with pytest.raises(ValueError, match="not a directory"):
        web._safe_target(str(target))


def test_safe_target_rejects_nonexistent_path(tmp_path):
    with pytest.raises(FileNotFoundError):
        web._safe_target(str(tmp_path / "missing"))


def test_web_assets_are_present_and_local():
    assert (web.STATIC_DIR / "index.html").is_file()
    assert (web.STATIC_DIR / "app.css").is_file()
    assert (web.STATIC_DIR / "app.js").is_file()
    html = (web.STATIC_DIR / "index.html").read_text(encoding="utf-8")
    assert 'src="/app.js"' in html
    assert 'href="/app.css"' in html
    assert "https://" not in html
