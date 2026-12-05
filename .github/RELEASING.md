# Publish aionwc to PyPI

## Register the Trusted Publisher

For the first release, add a GitHub pending publisher from your
[PyPI publishing settings](https://pypi.org/manage/account/publishing/).

| PyPI field | Value |
| --- | --- |
| PyPI project name | `aionwc` |
| Owner | `Sats-Lottu` |
| Repository name | `aionwc` |
| Workflow name | `publish.yml` |
| Environment name | `pypi` |

PyPI creates the project on the first successful upload. The workflow
authenticates through GitHub Actions OIDC.

## Automatic releases after merge

1. Set a new stable `MAJOR.MINOR.PATCH` version in `pyproject.toml`, update
   `CHANGELOG.md`, and add `.github/releases/v<version>.md` with release notes
   and any migration guidance. Submit the changes in a pull request.
2. Merge the reviewed pull request into `main`. The **Build and publish to
   PyPI** workflow runs the standard tests with 100% coverage, builds and
   validates the distributions, and runs the Docker integration tests.
3. After both checks pass, the workflow creates a GitHub release for that
   version at the merge commit. If a draft exists, it updates the target,
   notes, and assets before publishing. The same run publishes the checked
   distributions to PyPI through Trusted Publishing.

The workflow reads the version with `poetry version --short` and passes it
between jobs using GitHub Actions outputs. Release creation, draft updates,
asset uploads, and publication use the preinstalled GitHub CLI directly in
the workflow. There is no separate release helper script.

An already published version is not released again by later commits with the
same version. Rerunning the publishing commit can resume a failed PyPI upload;
existing PyPI files are skipped. Missing release notes or artifacts fail the
release job before publication. Automatic releases use stable versions;
prereleases can still use the manual release path below.

The workflow uses `contents: write` only for its GitHub release job and
`id-token: write` only for the PyPI job. It publishes to PyPI in the same run
because releases created with `GITHUB_TOKEN` do not trigger a second workflow.
See [GitHub's workflow trigger rules](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow).
The release commands follow the official
[`gh release create`](https://cli.github.com/manual/gh_release_create) and
[`gh release edit`](https://cli.github.com/manual/gh_release_edit) references.

## Manual validation and recovery

- Running **Build and publish to PyPI** manually still validates without
  creating or publishing a release.
- Publishing a GitHub release manually still starts tag validation, tests,
  integration, and PyPI publication. Its tag must match the package version.
- For a failed upload, rerun the failed publishing job or the original run.
- Confirm publication on the [PyPI project page](https://pypi.org/project/aionwc/).
