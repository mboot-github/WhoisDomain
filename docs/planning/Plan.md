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
- [x] #84 docs crosscheck; #85 tag == version.py check, --Version / --SupportedTld; #86 -I fix
- [x] #87 work/version removed (version.py single source), review list R1-R18
- [x] #89 R1-R3: privacy filter on values, dates UTC on any host, domain validation (#88 went into the
      work-version branch after #87 was merged; redone as #89)
- [x] #91 README 2.20261218.1 notes (#92 = same branch merged again, empty)
- [x] Release 2.20261218.1 (tag on f55c33e): PyPI, GitHub release; Docker job failed first (PyPI CDN lag),
      re-run ok: T25 pass, Docker Hub :2.20261218.1 = :latest, amd64 + arm64
- [x] #93 Dockerfile retries pip install (S8.10, T46)
- [x] CI rule check after release: 7 releases, 4 artifacts, none > 14 days -> no cleanup
- [x] #94 pkg-deps-fixes: R13 whodap>=0.2.0 + redis extra, CI installs declared deps only; R8 __all__;
      R12 iq server, cf domain_name; tests/ci_package.py (S12, T47-T50)
- [x] Branch review-r4-r7: R4 unknown dates -> None (strictDates), R5 cache, R6 pc copy, R7 partial answer;
      tests/ci_lookup.py (S13, T51-T55); README "next release" notes (merged as #95)
- [x] #99 ci-packaging: R14 (concurrency, timeouts, twine check, release after PyPI, notes = README section,
      pinned base image), R15 (classifiers, dead excludes), dependabot docker + analyzer (S8.12-S8.16, T58-T62)
- [x] #96 README.md on Docker Hub, workflow dockerhub-description.yml, called by release (S8.11); T56 pass (manual run)

## Next
- [ ] .cf live check when whois.dot.cf answers again (refused connections 2026-12-18; whois.cmc.iq does not resolve);
      user mailed dot.cf (2026-12-19), waiting for an answer
- [x] #104 small-fixes: export WhoisExceptionError, R9 cache, R10 rdap mapping, R11 threads / ProcFunc, remoteQ2 pc
      (S14, T67-T69); in the next release (user, 2026-12-18)
- [x] Branch repo-cleanup: R16 tracked junk and legacy scripts removed (user decision 2026-12-19, incl. Future.txt:
      whois is being retired, no investment in a whois format model); test3.py kept (simplistic mode by script name)
- [x] Same branch: dead code (vulture + eradicate): tldDb/groupers.py, WhoisRdap.fld, main.showAllCurrentTld,
      DataContext.originalDomain, -H/--having (no effect), stray TODO string, commented-out code, stale CLAUDE notes;
      IgnoreStrings/IgnoreStringsAdd exported; -r in usage. Kept: query() parameter list comment, noneStrings and
      tld_regexpr explanatory comments, public API that vulture flags (Domain fields, RedisCache, ProcFunc, remoteQ2)
- [x] Repo review R17 (docs) (branch docs-r17, S17, T75-T77)
- [x] R18 rest: bug_report template for whoisdomain (branch bug-template, S8.18, T82)
- [x] Thread-safety test of the rdap client cache (branch cache-thread-test, S3.2, T86)
- [x] Lazy whodap / httpx2 import (branch lazy-whodap, S3.5, T87): import 121-147 ms -> 92-98 ms
- [x] Lazy `tld` import (branch lazy-tld, S21.1, T88): ~10 ms, 31 modules (the 30 ms -X importtime figure counted shared stdlib)
- [x] rdap 429 backoff (branch rdap-429, S22, T89-T90); README notes for 429 + lazy imports (missed in #117/#118)
- [x] Analyzer rerun (branch analyzer-rerun): S10.10-S10.11, S23 special-use names (user idea, WhoisReservedDomainError),
      S24 81 rdap-only tlds + gi/sc/win servers (user chose both recommended options 2026-12-19)
- [x] 10 dead tlds (branch dead-tlds, S24.3, T94): 8 private (9 keys + عراق); mw, sx kept (local resolver NXDOMAIN only);
      analyzer asks public resolvers too (S10.12). #121 merged with lint red (161-char comment; fix commit was not
      pushed); #122 (branch sx-comment-length) fixed it, master CI green on 70066dd
- [ ] Parser gaps seen: nic.mw expiration_date None (registry `expire:` key, extend fr); recheck .sx later (DNS flaky)
- [x] Remote branches merged in #112-#123 deleted (user, 2026-12-19)
- [ ] Remote branches cli-argparse (#124), cli-r-f-fix, cli-ruleset-domain, zz-server-diff, donuts-rdap-only, docs-after-132, rdap-only-rest, docs-after-135, unicode-alias-keys, docs-after-137, whois-refused-reset, docs-after-139, hk-idn-test-domain, docs-after-141, hkirc-quota, docs-after-143, hk-dnssec merged: user to delete
- [x] 46 ZZ servers that resolve but differ from IANA's name and IP (centralnic / uniregistry / registry.click backends):
      check with live lookups before changing (rate limits) -> #130 (branch zz-server-diff, S28, T105-T108): 148 differ;
      CNAME chain: 101 same backend -> IANA name; 47 live: 42 moved to IANA's server, 5 kept (sd, 3 cn IDN, sg IDN)
      CI green. Crosscheck 2026-12-20: serverDiff on master = 5 differ (the kept C), ci_tlddb ok, S28 = code
- [x] Found in S28: ~240 tlds without whois at IANA (rdap only; academy, juegos, apple, desi, ...) keep a ZZ server
      (whois.donuts.co 236 x) that answers "TLD is not supported" -> branch donuts-rdap-only (S29, T109-T111):
      live check all 236 "TLD is not supported", all private; #132 CI green. Crosscheck 2026-12-20: 236 private,
      no tld on whois.donuts.co, ci_tlddb ok, serverDiff 5 differ (unchanged), S29 = code
- [x] Other rdap-only tlds with a ZZ server -> branch rdap-only-rest (S30, T112-T114): 134 checked live; 127 private
      (not supported / port 43 timeout or refused / no data) + 7 unicode alias keys; 7 kept (cd et sl za uk kred health),
      their answers as testdata; #134 CI green (#135 empty second merge). Crosscheck 2026-12-21: rdap-only tlds with a
      ZZ server = exactly the 7 kept, ci_tlddb ok, 72 testdata dirs, serverDiff 5 differ, S30 = code
- [x] Unicode alias keys overrode the punycode entry -> branch unicode-alias-keys (S31, T115-T118): 118 unicode keys
      dropped from ZZ, data they won with moved into the punycode entries (tw server, am / co.il / ae / ir extend,
      xn--ses554g knet); _initOne: ZZ punycode entry wins, override still wins. Only real change: онлайн gets
      whois.nic.xn--80asehdb (live ok). Old note "新闻 / 联通 wrong server" was wrong: only `_test` None.
      #137 merged, CI green. Crosscheck 2026-12-21: ZZ 1531 keys, 0 non-ascii, 606 private (13 were unicode keys),
      1526 tld entries; all ci tests, bin/test.sh 69/0, ruff, mypy ok; serverDiff 5 differ (xn--ses554g now by choice); S31 = code
- [x] make test 2026-12-21: hm / sy / hk gave FailedParsingWhoisOutput with an empty answer -> branch whois-refused-reset
      (S32, T119-T121): refused / reset without answer raised as WhoisCommandFailedError (was: message cut out,
      header parsed, since 2023). hk = hkirc rate limit (2 quick queries, then reset; hk + xn--j6w193g both test hkirc.hk)
      #139 merged. Crosscheck 2026-12-21: S32 = code (raise before cache put, other failures unchanged); ruff, mypy,
      all ci tests, bin/test.sh 69/0; docs/Usage.md WhoisCommandFailedError line extended. T121 (live make test) open
- [ ] hm (whois.registry.hm: 43 refused, 80 / 443 timeout) and sy (whois.tld.sy: 43 refused, 80 / 443 open; worked
      2026-12-19, testdata): IANA lists both, no rdap. Recheck in a few days; still down -> private registry (S24.3 way)
- [x] make test: xn--j6w193g (香港) used the same `_test` hkirc.hk as hk -> branch hk-idn-test-domain (S33, T122-T123):
      _test 香港互聯網註冊.香港 + testdata; hk domain_name no longer includes "Bundled Domain Name: ..."
      #141 merged (needed a second try: first blocked). Crosscheck 2026-12-21: S33 = code; ruff, mypy, all ci tests,
      bin/test.sh 70/0; ZZ 1531 keys, 606 private
- [x] Found in S33: testdata/hkirc.hk/input was a rate-limit answer -> branch hkirc-quota (S34, T124-T125):
      "time before starting another enquiry" in QuotaStrings (WhoisQuotaExceededError, not cached; ci_lookup test),
      testdata/hkirc.hk refreshed with a real answer. #143 merged. Crosscheck 2026-12-21: S34 = code; ruff, mypy,
      all ci tests, bin/test.sh 70/0 (hkirc.hk parses fully)
- [x] Found in S33: hk dnssec False although the answer has "DNSSEC: signedDelegation" -> branch hk-dnssec (S35, T126):
      value on the next line, "/"-separated parts; only the 2 hk testdata outputs change. #145 merged. Crosscheck
      2026-12-21: S35 = code; ruff, mypy, all ci tests, bin/test.sh 70/0; testdata dnssec True 13, False 51
- [ ] Found in S35: sgnic.sg "DNSSEC:" next line "signed", register.bg "DNSSEC: active": both give dnssec False; check
      what these registries print for an unsigned domain before accepting "signed" / "active"
- [ ] Found in S33: tlds sharing one `_test` (live make test asks the same server twice): am / xn--y9a3aq (amnic.net),
      ir / xn--mgba3a4f16a (nic.ir), sy / xn--ogbpf8fl (tld.sy), co.th / th, xn--55qw42g / xn--zfr164b (conac.cn,
      not in the tld, S28.3), 10 India IDN tlds (nixiregistry.in); only hkirc is known to rate limit
- [ ] S28.3 kept: sd (both servers time out), xn--55qw42g / xn--zfr164b (test domain conac.cn is not in the tld),
      xn--yfro4i67o (both error codes): recheck later. xn--ses554g: settled in S31 (knet, IANA server port 43 timeout)
- [ ] Skipped for now (user asked risk/gain 2026-12-19): lazy TLD regex table (helpers.py MY_TLD_INFO): ~20 ms of
      ~220 ms import, 4 entry points + lock + merge order to handle. Next candidate was lazy `tld` import:
      done below
- [ ] From CLAUDE_TODO: module globals (MY_TLD_INFO, CACHE_STUB, LastWhois, main() globals) -> a client class,
      module functions as thin wrappers around a default instance
- [x] From CLAUDE_TODO: getopt -> argparse in main.py (#124, S25, T95-T98, CI green 3.11-3.15); -D bug fixed;
      user decisions 2026-12-19: A extra words exit 2, B no positional domain, C argparse help (recommended options)
- [x] Found in S25 (pre-existing): `-R` prints `<function R.<locals>.reFindAll ...>` instead of the regex
      (ShowRuleset expects re.compile reprs); `-f` silently skips a file not ending in .txt (getTestFileOne)
      -> #126 (branch cli-r-f-fix, S26, T99-T101): finders carry rule / ignoreCase, -f any file, -f dir exit 101;
      CI green 3.11-3.15. Crosscheck 2026-12-20: S26 = code; all 13560 callable rules have `rule` (none fall back)
- [x] Found in crosscheck S26 (pre-existing): `-R -d google.com` / unknown tld prints nothing, exit 0: take the tld
      of a domain, message + exit 1 for an unknown tld -> #128 (branch cli-ruleset-domain, S27, T102-T104); also
      filterTldToSupportedPattern IndexError on one label fixed. CI green 3.11-3.15. Crosscheck 2026-12-20: S27 = code;
      every ZZ key has a ruleset; reserved keys (localhost, example) show their `_reserved` entry with -R
- [ ] Ambiguous dd/mm vs mm/dd dates: per-TLD format needs data on which registries use mm/dd
- [x] #105 release PR 2.20261218.2: version.py, README section renamed, Docker.md example
- [x] Release 2.20261218.2 (#105, tag on 3f4f37a): PyPI (wheel + sdist, whodap>=0.2.0, redis extra), Docker Hub
      :2.20261218.2 = :latest amd64 + arm64 (`-V` ok, Python 3.15.2), Docker Hub page updated, GitHub release with
      notes = section (T62 pass). GitHub release job hung in checkout (runner), cancelled at 10 min; re-run ok.
- [x] CI rule after release: 8 releases, 7 artifacts, none older than 14 days -> no cleanup
- [x] README `## next release (not yet published)` added again; release notes link on its own line
- [ ] T46 on a real tag: next release's Docker job (retry only shows if PyPI lags; not seen at 2.20261218.2)
- [ ] Later (user, 2026-12-19): tell Home Assistant whois integration maintainers about the new release (they pin 2.20260806.3)
- [x] #101 ZZ updates (S7.4, T63): `.jo` -> whois.nic.net.jo, `xn--mgbcpq6gpa1a` (البحرين) and
      `.bh` -> whois.bhregistry.bh, helsinki/juniper/xihuan removed; testdata/register.bh
- [x] #103 ci-python315: CI matrix + classifier 3.15 (S8.17, T65-T66); dependabot #100 (Docker 3.15.2) merged already (#102 = same bump again)
- [ ] T64: .jo answer format: whois.nic.net.jo resolves but does not answer (dead server, user 2026-12-19);
      on hold, keep the ZZ entry
- [x] Analyzer rerun 2026-12-19: none of the 160 `_privateRegistry` entries has an IANA whois server now (branch analyzer-rerun)

## Found in crosscheck
- [x] `work/version` removed; version.py is the single source (S8.9, branch `work-version`).
      build.sh wrote version.py with single quotes + `# noqa` (would fail CI ruff format) — fixed
- [x] Release workflow checks tag == version.py before anything is published (S8.8, branch `version-checks`)
- [x] `--Version` / `--SupportedTld` fixed, CI test tests/ci_cli.py (S9.2, branch `version-checks`)
- [x] `-I` / `--IgnoreReturncode` handled (S9.3, branch `ignore-returncode`)

## Open questions / follow-ups
- [x] CI parser regression (branch repo-cleanup, S15, T70-T72): outputs regenerated, bin/test.sh offline + exit code, CI step
- [x] Parser bug amnic.net (branch amnic-parser, S16, T73-T74): empty fields took the next line; `_VALUE` pattern
- [x] #107 repo-cleanup: R16, dead code, parser regression in CI (S15)
- [x] `make build`, bin/build.sh (`git add .` + commit + tag + push) and bin/testLocalWhl.sh removed (branch quick-wins,
      S8.9): releases go through the tag workflow, CI job `package` checks the wheel
- [x] analyzer in CI: job lint-analyzer, ruff + format + mypy --strict (branch quick-wins, S10.9, T85)
- [x] `is True` / `is False` comparisons (29) -> truthiness (branch quick-wins, S20.1, T84)
- [x] analyzer: TLS workaround behind the company proxy (osTrust adapter, S10.10)
- [ ] whois `registrant_country` to ISO codes: decided NOT now (2026-12-18)
- [ ] `.fi` / `.br` / `.is`: rdap has no registrar entity; whois has it for .fi. Whois fallback when
      registrar empty was declined; revisit if users ask
- [ ] Many ccTLDs have no rdap server (de, jp, it, es, se, dk, ch, at, be, eu, io, co, me, ...): whois only
- [x] rdap rate limits (seen: .shop, .nl HTTP 429): per-TLD cooldown + rdapOnly retries, Retry-After (branch rdap-429, S22, T89-T90; user chose hybrid + Retry-After 2026-12-19)
- [ ] Manual tests T9-T13 could become CI tests with mocked HTTP
- [ ] whodap gaps (fn only, no org/JSContact/publicIds/cc): consider upstream issue/PR
- [x] Ask IT: company proxy CA certs lack critical basicConstraints (breaks Python >= 3.13 strict TLS); user mailed IT 2026-12-19

## Repo review 2026-12-18 (R-ids for reference; R1-R3 fixed in #89, S11; R8, R12, R13 #94, S12; R4-R7 #95, S13)
Library (HA = Home Assistant path `query(domain, whoisOnly=True)`):
- [x] R1 high, HA: IgnoreStrings ("hidden", "None") drop any whois line containing them, incl. `Domain Name:` /
      `Name Server:` (hidden-valley.com -> None). Match only the value, whole word. (whoisParser.py ~254)
- [x] R2 high, HA: dates with offset converted to host local time then labelled UTC (TZ=America/New_York:
      +03:00 date 4 h off). Use `astimezone(dt.UTC)`. (handleDateStrings.py ~140) — verified
- [x] R3 medium, HA: domain starting with "-" goes to whois as an option (`-hevil.com` = `-h evil.com`);
      no check for whitespace, "/", ":", empty labels. Reject + pass `--`. — verified
- [x] R4 medium: unknown date format ("... UTC", >6 fraction digits, bad "ml" custom) fails the whole query
- [x] R5 medium: cache stores quota/error answers (48 h); redis/dbm caches never expire
- [x] R6 medium: ParameterContext mutated per query (server, slow_down, raw flags): reused pc leaks the
      first TLD's server to the next query. Copy pc in q2().
- [x] R7 medium: parse_partial_response only works with ignore_returncode (killed child -> returncode -9)
- [x] R8 medium: `__all__` lists RedisCache without redis -> `from whoisdomain import *` fails — verified
- [x] R9 low: in-memory cache never evicts; CACHE_STUB fixed by first pc; file cache not atomic
- [x] R10 low: rdap `registrant` prefers email over organization; rdap result has no `tld`; rdap datetimes
      may be tz-aware vs naive whois datetimes (unverified)
- [x] R11 low: lastWhois global not thread-safe; procFunc restart only on ECONNRESET (not EPIPE/EOF)
- [x] R12 low: ZZ["iq"] server has a leading space; ZZ["cf"] has domain_name None (every .cf -> no data) — verified
Packaging / CI:
- [x] R13 pyproject `whodap>=0.1.16` but code needs whodap >= 0.2.0 (httpx2; 0.1.x uses httpx) — verified on PyPI.
      redis not an optional extra. CI test job pre-installs tld/whodap, hiding missing declared deps.
- [x] R14 CI: no concurrency group (push + pull_request double runs); release jobs without timeout-minutes;
      GitHub release does not wait for PyPI; release notes = whole README; Dockerfile `python:alpine` unpinned;
      no `twine check`; lint installs unused dateutil/requests stubs
- [x] R15 pyproject: no Python 3.11-3.14 / Typing :: Typed classifiers; dead hatch excludes
Repo hygiene (user decision):
- [x] R16 tracked junk: test.db, sqlitekvstore.py-xx, pylint.txt (ignored but tracked), Future.txt, bin/jj.sh,
      bin/test.py, bin/test_adjust.py, root test*.py / t*.py / testProc.py, TODO, CLAUDE_TODO,
      tests/ legacy scripts + tests/Makefile (calls testFr.py, wrong case), whoisdomain-memory-soak/
- [x] R17 docs: Features.md (Python >= 3.9, command `domainwhois`), whoisdomain-cli.md missing options and
      examples on non-existent tests/ok-domains.txt, usage() lacks several options, index.html old query()
      signature, Updates.md stops at v1, Authors.md broken link to Historical.txt, README "v2 will use whodap"
- [x] R18 GitHub: dependabot (done with R14, S8.16); bug_report template (branch bug-template, S8.18)
- [x] rdap redacted registrant (branch rdap-redacted, S18, T79-T80)
- [x] "stdbuf: failed to execute process" = whois cli missing (stdbuf fine): clear error (branch stdbuf-fallback, S19, T81)
- [x] docs/Updates.md full history incl. 2.x (branch updates-history, S17.5, T78)
- [x] #112 merged (stdbuf-fallback, S19)
- [x] README keeps the 2 most recent releases + next (branch readme-trim, S17.6, T83); docs/Updates.md has them all
- [x] #113 merged (bug-template, R18); #114 merged (readme-trim)
