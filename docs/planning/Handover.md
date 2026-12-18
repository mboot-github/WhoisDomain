# Handover (snapshot 2026-12-18, R4-R7 branch)

## State
- master = 22c0fd3 "Pkg deps fixes (#94)" (R13, R8, R12). CI green.
- Released 2.20261218.1 (tag on f55c33e = #91): PyPI, GitHub release (whl + tar.gz), Docker Hub
  `mbootgithub/whoisdomain:2.20261218.1` = `:latest`, amd64 + arm64 (T25 pass). First Docker job failed on a
  stale PyPI CDN index; re-run (attempt 2) ok; #93 adds the retry for the next release.
- #92 = README branch merged a second time, empty diff.
- `whoisdomain/version.py` = 2.20261218.1. A next release needs a new version (bin/build.sh bumps to the date).
- CI rule checked after release: 7 releases, 4 artifacts, none older than 14 days -> nothing to clean.
- Branch `review-r4-r7` (from master 22c0fd3): R4 unknown dates -> None + warning (`strictDates` option, cli sets it),
  R5 cache (no quota/error answers, dbm/redis expiry), R6 pc copy in q2, R7 partial answer after timeout;
  tests/ci_lookup.py (S13, T51-T55), README "next release" section, docs.
- Remote leftovers the user may delete: branches work-version, review-fixes, readme-release-notes,
  docker-pypi-retry, docs-handover, pkg-deps-fixes (all on master).

## Where work stopped
- review-r4-r7 committed, ready for push + PR. Open: R9-R11, R14-R18 (Plan.md "Repo review"), Docker Hub README.

## Next steps
1. Merge review-r4-r7, check CI runs tests/ci_lookup.py on 3.11-3.14.
2. Docker Hub README (user request): release step `peter-evans/dockerhub-description`; token needs Read, Write, Delete.
3. R14-R15 (CI/pyproject), R9-R11 (low), R16-R18 (cleanup: user decides per file).
4. ZZ updates from the analyzer run (.jo, .bh / البحرين, retired helsinki/juniper/xihuan).
5. Parser regression in CI: regenerate testdata/*/output with `--whoisOnly`, bin/test.sh fail on diff.
6. Next release: confirm T46 (Docker retry) in the job log if PyPI lags.

## Open decisions (user)
- Telling Home Assistant maintainers (they pin 2.20260806.3) about 2.20261218.1.
- Which loose/legacy files to delete (R16); keep GitHub Pages docs (R17)?
- `make test` (live, 20+ min) stays out of CI (user, 2026-12-18).

## How to run / test
- Local lint = CI lint: `make check`, `make format`, `make mypy` (venv, ruff 0.17.8, mypy 2.5.0, whoisdomain/ only).
  The system ruff is 0.17.2 and reports different rules: use the venv / pinned version.
- CI tests (offline unless noted), from the repo root with the package importable (`PYTHONPATH=.` or installed):
  `tests/ci_rdap_registrar.py`, `tests/ci_idn.py`, `tests/ci_cli.py` (needs `whoisdomain` on PATH),
  `tests/ci_parse.py`, `tests/ci_package.py`, `tests/ci_lookup.py` (fake whois via `cmd=`), live: `tests/ci_live_lookup.py`.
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
- Tests that query offline must reset the global cache (`doWhoisCommand.CACHE_STUB`), else an earlier answer is used.
- `WhoisExceptionError` is not exported from `whoisdomain`; import it from `whoisdomain.exceptions`.
- Invalid domains now raise `WhoisInvalidDomainError` (base WhoisExceptionError) also for HA (simplistic=False).

## Files to read first
- `docs/planning/Plan.md` (Next, Repo review R4-R18), `Spec.md` (S8 release, S11 parsing), `Tests.md`
- `.github/workflows/create-release-from-tag.yml`, `.github/workflows/lint.yml`
- `whoisdomain/whoisParser.py`, `handleDateStrings.py`, `idnDomain.py`, `doWhoisCommand.py` (cache, R5)
