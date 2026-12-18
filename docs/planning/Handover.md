# Handover (snapshot 2026-12-18, after release 2.20261218.1)

## State
- master = 4010a26 "Dockerfile: retry pip install while PyPI CDN lags behind a new release (#93)". CI green.
- Released 2.20261218.1 (tag on f55c33e = #91): PyPI, GitHub release (whl + tar.gz), Docker Hub
  `mbootgithub/whoisdomain:2.20261218.1` = `:latest`, amd64 + arm64 (T25 pass). First Docker job failed on a
  stale PyPI CDN index; re-run (attempt 2) ok; #93 adds the retry for the next release.
- #92 = README branch merged a second time, empty diff.
- `whoisdomain/version.py` = 2.20261218.1. A next release needs a new version (bin/build.sh bumps to the date).
- CI rule checked after release: 7 releases, 4 artifacts, none older than 14 days -> nothing to clean.
- Branch `pkg-deps-fixes` (from master 4010a26): R13, R8, R12 + tests/ci_package.py (S12, T47-T50) + docs.
  Includes the handover commit of the local, never-pushed `docs-after-release` (delete that branch).
- Remote leftovers the user may delete: branches work-version, review-fixes, readme-release-notes,
  docker-pypi-retry, docs-handover (all on master).

## Where work stopped
- pkg-deps-fixes ready for push + PR. Repo review R4-R7, R9-R11, R14-R18 open (Plan.md "Repo review").

## Next steps
1. Merge pkg-deps-fixes, check CI test job (now `pip install .` only, plus tests/ci_package.py).
   Then R4-R7 (library, medium), R14-R15 (CI/pyproject), R16-R18 (cleanup: user decides per file).
2. ZZ updates from the analyzer run (.jo, .bh / البحرين, retired helsinki/juniper/xihuan).
3. Parser regression in CI: regenerate testdata/*/output with `--whoisOnly`, bin/test.sh fail on diff.
4. Next release: confirm T46 (Docker retry) in the job log if PyPI lags.

## Open decisions (user)
- Telling Home Assistant maintainers (they pin 2.20260806.3) about 2.20261218.1.
- Which loose/legacy files to delete (R16); keep GitHub Pages docs (R17)?
- `make test` (live, 20+ min) stays out of CI (user, 2026-12-18).

## How to run / test
- Local lint = CI lint: `make check`, `make format`, `make mypy` (venv, ruff 0.17.8, mypy 2.5.0, whoisdomain/ only).
  The system ruff is 0.17.2 and reports different rules: use the venv / pinned version.
- CI tests (offline unless noted), from the repo root with the package importable (`PYTHONPATH=.` or installed):
  `tests/ci_rdap_registrar.py`, `tests/ci_idn.py`, `tests/ci_cli.py` (needs `whoisdomain` on PATH),
  `tests/ci_parse.py`, `tests/ci_package.py`, live: `tests/ci_live_lookup.py`.
- Offline whois parse: `TEST_WHOIS_PYTHON=testdata ./test2.py --whoisOnly -d google.com`.
  Compare branches: run that for every testdata domain on master (git archive) and the branch, also with
  `TZ=America/New_York`, and diff.
- Docker behind the company proxy: `make -f Makefile.docker docker_build CACERT=/etc/ssl/certs/ca-certificates.crt`.
- Workflows: `actionlint`.

## Gotchas
- Release: right after PyPI publish some CDN nodes serve an old index; Dockerfile retries (#93).
  `gh run rerun` by the user did not always take: check `attempt` in `gh run view`.
- Claude's gh is read-only, no GitHub SSH key: user pushes; PR via compare URL. Check remote head after push.
- `git fetch origin` (SSH) fails for Claude: `git fetch https://github.com/mboot-github/WhoisDomain.git master:refs/remotes/origin/master`.
- User squash-merges. Stacked PRs: merge the base PR only after the stacked one is merged into it, or
  (simpler) give each PR master as base and rebase with `git rebase --onto origin/master <old-base>`.
- docs/planning Spec/Tests numbers collide between parallel branches: renumber on rebase.
- Company proxy CA lacks critical basicConstraints: Python >= 3.13 rejects it (rdap, pip in containers, apk).
- Invalid domains now raise `WhoisInvalidDomainError` (base WhoisExceptionError) also for HA (simplistic=False).

## Files to read first
- `docs/planning/Plan.md` (Next, Repo review R4-R18), `Spec.md` (S8 release, S11 parsing), `Tests.md`
- `.github/workflows/create-release-from-tag.yml`, `.github/workflows/lint.yml`
- `whoisdomain/whoisParser.py`, `handleDateStrings.py`, `idnDomain.py`, `doWhoisCommand.py` (cache, R5)
