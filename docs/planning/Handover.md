# Handover (snapshot 2026-12-18, after #83)

## State
- master = 5df5f2b "Makefile: same tools and scope as CI; safe python pick (#83)"; contains #74-#83. CI green.
- Version in `whoisdomain/version.py` = 2.20261218.1, README has the entry. Not tagged yet (latest tag 2.20260806.3).
- Branch `docs-crosscheck` (this snapshot): Plan.md, Handover.md, conversation log, docs/Docker.md. No code.
- Repo secrets DOCKERHUB_USERNAME / DOCKERHUB_TOKEN added by the user (Claude cannot see them).

## Where work stopped
- Crosscheck done, code matches Spec S1-S10. Docs committed on `docs-crosscheck`; user pushes, PR, merge.

## Next steps
1. Release when the user says so: tag `2.20261218.1` on master (`bin/build.sh` or `git tag -m ... 2.20261218.1`;
   tag must equal version.py). Watch "Publish and Release": build, PyPI, GitHub release, Docker job.
   Verify T25: Docker Hub tags `2.20261218.1` and `latest`, amd64 + arm64. If the Docker login fails: secrets.
2. After the release: global CI rule (6 releases, 0 artifacts now) -> propose keeping newest 2 releases if asked.
3. Branch `version-checks` (tag == version.py check, `--Version` / `--SupportedTld`): push, PR, merge.
   Merged as #85, #86. Branch `work-version` (version.py single source + review list) then `review-fixes`
   (R1-R3, stacked on work-version): push both, PR, merge in that order.
4. ZZ updates from the analyzer run (.jo, .bh / البحرين, retired helsinki/juniper/xihuan), new branch.
5. Parser regression test for CI (regenerate testdata outputs with `--whoisOnly`, fail on diff).

## Open decisions (user)
- Release timing; telling Home Assistant maintainers (they pin 2.20260806.3).
- Loose files in repo root; whether `make build` keeps running bin/test.sh / testLocalWhl.sh.

## How to run / test
- Local lint = CI lint: `make check`, `make format`, `make mypy` (venv, ruff 0.17.8, mypy 2.5.0, whoisdomain/ only).
- CI offline tests: `python tests/ci_rdap_registrar.py`, `python tests/ci_idn.py`; live: `tests/ci_live_lookup.py`.
- Offline whois parse of one domain: `TEST_WHOIS_PYTHON=testdata ./test2.py --whoisOnly -d google.com`.
- Docker locally behind the company proxy:
  `docker build --secret id=cacert,src=/etc/ssl/certs/ca-certificates.crt --build-arg VERSION=<v> -t x .`
  (or `make -f Makefile.docker docker_build CACERT=...`; note Makefile.docker reads stale `work/version`).
- Workflows: `actionlint` is installed locally.

## Gotchas
- Claude's gh is read-only, no GitHub SSH key: user pushes; PR via compare URL. Check remote head after push.
- `git fetch origin` (SSH) fails for Claude: `git fetch https://github.com/mboot-github/WhoisDomain.git master:refs/remotes/origin/master`.
- User merges with squash: stacked branches must be moved with `git rebase --onto origin/master <old-base>`.
- docs/planning Spec/Tests numbers collide between parallel branches: renumber on rebase.
- Company proxy CA lacks critical basicConstraints: Python >= 3.13 rejects it (rdap, pip in containers, alpine apk).
  The library falls back to whois; `--useTruststore` for rdap on the host.
- Published 2.20260806.3 has no rdap->whois fallback when client creation fails (fixed in #75).
- Release Docker job installs whoisdomain==TAG from PyPI (waits up to 10 min), smoke test does one live lookup.

## Files to read first
- `docs/planning/Plan.md`, `Spec.md` (S8 release, S2 CI), `Tests.md` (T25 open)
- `.github/workflows/create-release-from-tag.yml`, `.github/workflows/lint.yml`
- `Makefile`, `Makefile.inc`, `Makefile.docker`, `Dockerfile`, `bin/build.sh`
