"""Publish a checked main-branch version without relying on recursive events."""

import json
import os
import re
import subprocess
import tomllib
from pathlib import Path


def gh(*arguments: str) -> str:
    return subprocess.check_output(["gh", *arguments], text=True)


def release(root: Path, repository: str, commit: str) -> bool:
    """Create or publish a draft, or resume publication of this exact commit."""
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    version = project["version"]
    if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) is None:
        raise ValueError("Automatic releases require a stable MAJOR.MINOR.PATCH version")
    tag = f"v{version}"
    pages = json.loads(gh("api", f"repos/{repository}/releases", "--paginate", "--slurp"))
    existing = next((item for page in pages for item in page if item["tag_name"] == tag), None)
    if existing is not None and not existing["draft"]:
        # A rerun may need to finish PyPI publication. A later commit with the
        # same version must not publish different artifacts under an old tag.
        return existing["target_commitish"] == commit

    notes = root / ".github" / "releases" / f"{tag}.md"
    artifacts = [root / "dist" / f"aionwc-{version}-py3-none-any.whl",
                 root / "dist" / f"aionwc-{version}.tar.gz"]
    for required in [notes, *artifacts]:
        if not required.is_file():
            raise FileNotFoundError(f"Missing release input: {required.name}")
    options = ("--repo", repository, "--target", commit,
               "--title", f"aionwc {tag}", "--notes-file", str(notes))
    if existing is None:
        gh("release", "create", tag, "--draft", *options, *(str(path) for path in artifacts))
    else:
        gh("release", "edit", tag, *options)
        gh("release", "upload", tag, "--repo", repository, "--clobber",
           *(str(path) for path in artifacts))
    gh("release", "edit", tag, "--repo", repository, "--draft=false")
    return True


def main(root: Path | None = None) -> None:
    if os.environ.get("GITHUB_EVENT_NAME") != "push" or os.environ.get("GITHUB_REF") != "refs/heads/main":
        raise RuntimeError("Automatic publication is restricted to main-branch pushes")
    publish = release(
        Path(__file__).resolve().parents[2] if root is None else root,
        os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_SHA"],
    )
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write(f"publish={str(publish).lower()}\n")


if __name__ == "__main__":
    main()
