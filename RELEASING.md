# Releasing cryptexpiry

## One-time setup

1. **GitHub account for the project.** If you publish under a pseudonym, use a separate
   account. In its email settings, turn on "Keep my email address private" and
   "Block command line pushes that expose my email".
2. **Commit identity for this repo only** (doesn't touch your other projects):

   ```bash
   git config user.name  "Alright-Buddy"
   git config user.email "<id>+Alright-Buddy@users.noreply.github.com"
   ```

   The noreply address is shown in the GitHub email settings. Check with `git log` before
   the first push: every commit shows its author name and email publicly.
3. **Placeholders**: done. The files point to `github.com/Alright-Buddy/cryptexpiry`. If the
   account or repository is ever renamed, search the repo for `Alright-Buddy`.
4. **PyPI account** under the same pseudonym, with two-factor authentication on.
5. **Trusted publisher on PyPI** (pypi.org → your account → Publishing → add a pending
   publisher):
   - PyPI project name: `cryptexpiry`
   - Owner / repository: `Alright-Buddy` / `cryptexpiry`
   - Workflow name: `release.yml`
   - Environment name: `pypi`
6. **GitHub environment.** In the repo: Settings → Environments → New environment →
   `pypi`. Optionally require your approval before each publish.
7. **Private vulnerability reporting.** Settings → Code security → turn on "Private
   vulnerability reporting", so the link in `SECURITY.md` works. Turn on Dependabot alerts
   in the same place; `.github/dependabot.yml` already keeps the workflows' actions current.

A pending publisher does **not** reserve the name `cryptexpiry` on PyPI: only the first
upload does. Publish the first release soon after the repo goes public.

## Every release

1. Bump `version` in `pyproject.toml` and `__version__` in `src/cryptexpiry/__init__.py`, and the
   `@v…` examples in `README.md`, `action.yml`, `.pre-commit-hooks.yaml` and
   `examples/github-action.yml` (a test checks they all agree). Add the changes to
   `CHANGELOG.md`.
2. Run the tests: `pip install -e ".[dev]" && python -m unittest discover tests`.
3. Commit, then create a GitHub release with the tag `v<version>` (for example `v0.6.0`).

The `release` workflow then tests, checks that the tag matches the version, builds and
publishes to PyPI. The GitHub Action and pre-commit hook pick up the new tag on their own.
