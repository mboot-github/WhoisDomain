# Handover (snapshot 2026-12-18, after #89)

## State
- master = 8eff422 "Parsing: privacy filter on values only, dates UTC on any host, reject invalid domains (#89)";
  contains #74-#89 (#88 merged into a side branch only; its content is #89). CI green.
- Version `whoisdomain/version.py` = 2.20261218.1 (single source; work/version is gone). Not tagged
  (latest tag 2.20260806.3). README has a 2.20261218.1 entry, but without today's later fixes.
- Branch `docs-handover`: this snapshot (Plan.md, Handover.md, log). No code.
- Repo secrets DOCKERHUB_USERNAME / DOCKERHUB_TOKEN added by the user (not visible to Claude).
- Remote leftovers the user may delete: branches work-version, review-fixes (content is on master).

## Where work stopped
- R1-R3 of the repo review are fixed and merged. R4-R18 open (Plan.md "Repo review" section).

## Next steps
1. README entry 2.20261218.1: add today's user-visible fixes (list in Plan.md "Next").
2. Release when the user says so: tag `2.20261218.1` on master (must equal version.py; bin/build.sh on
   another day would bump to that day's date). Watch "Publish and Release": tag check, build, PyPI,
   GitHub release, Docker job. Verify T25: Docker Hub `2.20261218.1` + `latest`, amd64 + arm64.
3. After the release: global CI rule (6 releases, 0 artifacts) -> propose keeping the newest 2 only if asked.
4. Repo review R4-R8, R12 (library, medium), then R13-R15 (packaging/CI), R16-R18 (cleanup: user decides per file).
5. ZZ updates from the analyzer run (.jo, .bh / البحرين, retired helsinki/juniper/xihuan).
6. Parser regression in CI: regenerate testdata/*/output with `--whoisOnly`, bin/test.sh fail on diff.

## Open decisions (user)
- Release timing; telling Home Assistant maintainers (they pin 2.20260806.3).
- Which loose/legacy files to delete (R16); keep GitHub Pages docs (R17)?
- `make test` (live, 20+ min) stays out of CI (user, 2026-12-18).

## How to run / test
- Local lint = CI lint: `make check`, `make format`, `make mypy` (venv, ruff 0.17.8, mypy 2.5.0, whoisdomain/ only).
  The system ruff is 0.17.2 and reports different rules: use the venv / pinned version.
- CI tests (offline unless noted), from the repo root with the package importable (`PYTHONPATH=.` or installed):
  `tests/ci_rdap_registrar.py`, `tests/ci_idn.py`, `tests/ci_cli.py` (needs `whoisdomain` on PATH),
  `tests/ci_parse.py`, live: `tests/ci_live_lookup.py`.
- Offline whois parse: `TEST_WHOIS_PYTHON=testdata ./test2.py --whoisOnly -d google.com`.
  Compare branches: run that for every testdata domain on master (git archive) and the branch, also with
  `TZ=America/New_York`, and diff.
- Docker behind the company proxy: `make -f Makefile.docker docker_build CACERT=/etc/ssl/certs/ca-certificates.crt`.
- Workflows: `actionlint`.

## Gotchas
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
