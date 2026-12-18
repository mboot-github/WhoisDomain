# Plan

## Done (2026-12-18)
- [x] #74 CI: pin ruff, no `--fix`, noqa -> ruff: ignore, Python >= 3.11, basic live lookup
- [x] #75 rdap: fall back to whois on client setup failure, client reuse, `useTruststore`,
      registrar name first, `DataResponse.__repr__`, registrar raw fallback, `registrar_iana_id`
- [x] #76 rdap: `registrant_country` as ISO code, `registrar_country`, country table + generator,
      version 2.20261218.1, README entry
- [x] Verified Home Assistant impact: none (uses `whoisOnly=True`, Python >= 3.14.2)
- [x] #77 docs/planning
- [x] #78 IDNA2008 + bidi cleanup for all lookups, punycode to whois, rdap for unicode domains
- [x] #79 ZZ cleanup: duplicates + mangled keys removed, .in servers fixed
- [x] #80 release workflow publishes the Docker image (multi-arch, :TAG + :latest, smoke test);
      Dockerfile `cacert` build secret; `-j` json fix for datetime fields. Secrets added by user.
- [x] #81 analyzer: IDN names, real NULL, sql parameters, cache expiry, retry/status, resolver,
      IANA json export instead of scraping, PSL level, types, Makefile, vtmp/ untracked
- [x] #82 CI lint: `ruff format --check`, `mypy --strict`; removed Makefile.pypi, Dockerfile-test,
      testpypi/twine scripts, dockerPush and broken docker test targets
- [x] #83 top-level Makefile: pinned ruff/mypy in venv, whoisdomain/ only, python >= 3.11 pick,
      t2 target and rl-secure cleanup removed
- [x] Crosscheck Spec / Plan / code (2026-12-18): code matches Spec S1-S10; findings below

## Next
- [ ] Release: tag `2.20261218.1` on master (= whoisdomain/version.py) -> PyPI, GitHub release, Docker Hub.
      Check T25: Docker Hub has `mbootgithub/whoisdomain:2.20261218.1` and `:latest`, arm64 + amd64
- [ ] After release: check CI artifacts / release count (global rule: warn if > 2 releases and artifacts > 14 days;
      now 6 releases, 0 artifacts)
- [ ] Optional: tell Home Assistant whois integration maintainers about the new release (they pin 2.20260806.3)
- [ ] ZZ updates found by the fresh analyzer run, new branch: `.jo` -> whois.nic.net.jo,
      `xn--mgbcpq6gpa1a` (البحرين) and `.bh` -> whois.bhregistry.bh, helsinki/juniper/xihuan retired at IANA

## Found in crosscheck
- [ ] `work/version` (tracked) is 2.20260805.2, version.py is 2.20261218.1. Makefile.docker and
      bin/testLocalWhl.sh read work/version; bin/build.sh rewrites it. Running `make -f Makefile.docker`
      before the next build.sh builds an old version.
- [ ] Release workflow does not check tag == version.py before PyPI upload; a mismatch is only caught by
      the Docker smoke test, after PyPI is already published. Add an early check in the build job.

## Open questions / follow-ups
- [ ] CI parser regression: regenerate testdata/*/output with `--whoisOnly`, make bin/test.sh fail on diff, add to CI
- [ ] `make build` runs stale bin/test.sh and live testLocalWhl.sh (decide after parser regression fix)
- [ ] bin/build.sh does `git add .` + commit + tag + push: commits any loose file in the repo root
- [ ] Repo root has loose files (t1.py, t2.py, test*.py, testProc.py, test.db, myapp.log, mypy.out, pylint.txt)
- [ ] analyzer: not in CI (ruff/mypy on analizer/ only run locally)
- [ ] analyzer: `make` needs the TLS workaround behind the company proxy (requests uses certifi; Python >= 3.13 strict X.509)
- [ ] whois `registrant_country` to ISO codes: decided NOT now (2026-12-18)
- [ ] `.fi` / `.br` / `.is`: rdap has no registrar entity; whois has it for .fi. Whois fallback when
      registrar empty was declined; revisit if users ask
- [ ] Many ccTLDs have no rdap server (de, jp, it, es, se, dk, ch, at, be, eu, io, co, me, ...): whois only
- [ ] rdap rate limits (seen: .shop, .nl HTTP 429): no retry/backoff in rdap path; whois fallback covers it
- [ ] Manual tests T9-T13 could become CI tests with mocked HTTP
- [ ] whodap gaps (fn only, no org/JSContact/publicIds/cc): consider upstream issue/PR
- [ ] Ask IT: company proxy CA certs lack critical basicConstraints (breaks Python >= 3.13 strict TLS)
- [ ] CLI `--Version` long option: main.py tests `opt in {"-V", "Version"}` (no `--`), same for `SupportedTld`
