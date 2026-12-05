import importlib.util
import json
import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / ".github" / "scripts" / "release.py"
SPEC = importlib.util.spec_from_file_location("release_automation", SCRIPT)
automation = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(automation)
REPOSITORY = "Sats-Lottu/aionwc"
COMMIT = "ab" * 20


@pytest.fixture
def release_root(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "0.3.0"\n', encoding="utf-8")
    (tmp_path / ".github" / "releases").mkdir(parents=True)
    (tmp_path / ".github" / "releases" / "v0.3.0.md").write_text("Release notes", encoding="utf-8")
    (tmp_path / "dist").mkdir()
    for name in ("aionwc-0.3.0-py3-none-any.whl", "aionwc-0.3.0.tar.gz"):
        (tmp_path / "dist" / name).write_bytes(b"checked artifact")
    return tmp_path


def test_new_version_publishes_checked_artifacts_at_the_merge_commit(monkeypatch, release_root):
    command = Mock(side_effect=[json.dumps([[]]), "", ""])
    monkeypatch.setattr(automation, "gh", command)
    assert automation.release(release_root, REPOSITORY, COMMIT) is True
    create = command.call_args_list[1].args
    assert create[:4] == ("release", "create", "v0.3.0", "--draft")
    assert create[create.index("--target") + 1] == COMMIT
    assert str(release_root / "dist" / "aionwc-0.3.0.tar.gz") in create
    command.assert_called_with("release", "edit", "v0.3.0", "--repo", REPOSITORY, "--draft=false")


def test_existing_draft_is_retargeted_and_assets_updated_before_publication(monkeypatch, release_root):
    command = Mock(side_effect=[json.dumps([[], [{"tag_name": "v0.3.0", "draft": True}]]), "", "", ""])
    monkeypatch.setattr(automation, "gh", command)
    assert automation.release(release_root, REPOSITORY, COMMIT) is True
    edit = command.call_args_list[1].args
    assert edit[:3] == ("release", "edit", "v0.3.0")
    assert edit[edit.index("--target") + 1] == COMMIT
    upload = command.call_args_list[2].args
    assert upload[:3] == ("release", "upload", "v0.3.0") and "--clobber" in upload
    assert command.call_args_list[3].args[-1] == "--draft=false"


@pytest.mark.parametrize("target,expected", [(COMMIT, True), ("another-commit", False)])
def test_published_versions_only_resume_the_same_commit(monkeypatch, release_root, target, expected):
    command = Mock(return_value=json.dumps([[{"tag_name": "v0.3.0", "draft": False, "target_commitish": target}]]))
    monkeypatch.setattr(automation, "gh", command)
    assert automation.release(release_root, REPOSITORY, COMMIT) is expected
    command.assert_called_once()


@pytest.mark.parametrize("missing", [".github/releases/v0.3.0.md", "dist/aionwc-0.3.0.tar.gz"])
def test_missing_notes_or_artifacts_cannot_publish(monkeypatch, release_root, missing):
    (release_root / missing).unlink()
    command = Mock(return_value="[[]]")
    monkeypatch.setattr(automation, "gh", command)
    with pytest.raises(FileNotFoundError):
        automation.release(release_root, REPOSITORY, COMMIT)
    command.assert_called_once()


def test_invalid_version_and_api_errors_cannot_publish(monkeypatch, release_root):
    command = Mock(side_effect=subprocess.CalledProcessError(1, "gh"))
    monkeypatch.setattr(automation, "gh", command)
    with pytest.raises(subprocess.CalledProcessError):
        automation.release(release_root, REPOSITORY, COMMIT)
    (release_root / "pyproject.toml").write_text('[project]\nversion = "0.4.0rc1"\n', encoding="utf-8")
    command.reset_mock()
    with pytest.raises(ValueError, match="stable"):
        automation.release(release_root, REPOSITORY, COMMIT)
    command.assert_not_called()


@pytest.mark.parametrize("publish", [False, True])
def test_workflow_output_controls_pypi_publication(monkeypatch, tmp_path, publish):
    for name, value in {"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main",
                        "GITHUB_REPOSITORY": REPOSITORY, "GITHUB_SHA": COMMIT,
                        "GITHUB_OUTPUT": str(tmp_path / "outputs")}.items():
        monkeypatch.setenv(name, value)
    command = Mock(return_value=publish)
    monkeypatch.setattr(automation, "release", command)
    automation.main(tmp_path)
    command.assert_called_once_with(tmp_path, REPOSITORY, COMMIT)
    assert (tmp_path / "outputs").read_text() == f"publish={str(publish).lower()}\n"


def test_other_workflow_events_cannot_publish(monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    command = Mock()
    monkeypatch.setattr(automation, "release", command)
    with pytest.raises(RuntimeError, match="main-branch"):
        automation.main()
    command.assert_not_called()


def test_cli_helper_propagates_command_failures(monkeypatch):
    command = Mock(return_value="[[]]")
    monkeypatch.setattr(automation.subprocess, "check_output", command)
    assert automation.gh("api", "repos/example/releases") == "[[]]"
    command.assert_called_once_with(["gh", "api", "repos/example/releases"], text=True)
