# Plan

## Done (2026-12-18)
- [x] #74 CI: pin ruff, no `--fix`, noqa -> ruff: ignore, Python >= 3.11, basic live lookup
- [x] #75 rdap: fall back to whois on client setup failure, client reuse, `useTruststore`,
      registrar name first, `DataResponse.__repr__`, registrar raw fallback, `registrar_iana_id`
- [x] #76 rdap: `registrant_country` as ISO code, `registrar_country`, country table + generator,
      version 2.20261218.1, README entry
- [x] Verified Home Assistant impact: none (uses `whoisOnly=True`, Python >= 3.14.2)

- [x] branch idn-rtl: IDNA2008 + bidi cleanup for all lookups, punycode to whois, rdap for unicode domains (2026-12-18)

## Next
- [x] branch zz-cleanup: duplicates + mangled keys removed, .in servers fixed (2026-12-18)
- [x] branch analyzer-fixes: IDN names, real NULL in db, sql parameters, cache expiry, retry/status, resolver,
      IANA 2026 site layout, PSL level, types, Makefile, vtmp/ untracked (2026-12-18)
- [ ] Release: push tag `2.20261218.1` on master -> PyPI + GitHub release workflow
- [ ] After release: check CI artifacts / release count (global rule: warn if > 2 releases and artifacts > 14 days)
- [ ] Optional: tell Home Assistant whois integration maintainers about 2.20261218.1 (they pin 2.20260806.3)

- [ ] Branch `ci-docker-release`: docker publish job in tag workflow (S8). User: add secrets
      DOCKERHUB_USERNAME / DOCKERHUB_TOKEN, push branch, PR, merge before next tag
- [x] Makefile cleanup (branch `makefile-cleanup`, stacked on `analyzer-fixes`): mypy + ruff format in CI,
      Makefile.pypi / Dockerfile-test / testpypi scripts / dockerPush removed
- [x] Top-level Makefile (branch `makefile-toplevel`): pinned ruff/mypy, whoisdomain/ only, python >= 3.11 pick,
      t2 target and rl-secure cleanup removed
- [ ] `make build` runs stale bin/test.sh and live testLocalWhl.sh (decide after parser regression fix)
- [ ] CI parser regression: regenerate testdata/*/output with `--whoisOnly`, make bin/test.sh fail on diff, add to CI
- [ ] bin/build.sh does `git add .` + commit + tag + push: commits any loose file in the repo root

## Open questions / follow-ups
- [ ] whois `registrant_country` to ISO codes: decided NOT now (2026-12-18)
- [ ] `.fi` / `.br` / `.is`: rdap has no registrar entity; whois has it for .fi. Whois fallback when
      registrar empty was declined; revisit if users ask
- [ ] Many ccTLDs have no rdap server (de, jp, it, es, se, dk, ch, at, be, eu, io, co, me, ...): whois only
- [ ] rdap rate limits (seen: .shop, .nl HTTP 429): no retry/backoff in rdap path; whois fallback covers it
- [ ] Manual tests T9-T13 could become CI tests with mocked HTTP
- [ ] whodap gaps (fn only, no org/JSContact/publicIds/cc): consider upstream issue/PR
- [ ] Ask IT: company proxy CA certs lack critical basicConstraints (breaks Python >= 3.13 strict TLS)
- [ ] Repo root has loose files (t1.py, test*.py, test.db, myapp.log, mypy.out, pylint.txt, tmp, vtmp, work)
- [ ] mypy is not in CI
- [ ] analyzer: `make` needs the TLS workaround behind the company proxy (requests uses certifi; Python >= 3.13 strict X.509)
- [x] analyzer: TLD data from the IANA json export instead of scraping ~1600 pages (registration_url is exact again)
- [ ] analyzer: not in CI (ruff/mypy on analizer/ only run locally)
- [ ] ZZ updates found by the fresh analyzer run (2026-12-18), new branch: `.jo` -> whois.nic.net.jo,
      `xn--mgbcpq6gpa1a` (البحرين) and `.bh` -> whois.bhregistry.bh, helsinki/juniper/xihuan retired at IANA
