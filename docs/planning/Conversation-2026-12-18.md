# Conversation 2026-12-18

1. Inspected project; CI lint failed on master. Cause: unpinned ruff 0.17.8 with `preview = true`
   added RUF105 (noqa -> ruff: ignore) and ICN001 (`import datetime as dt`). Not a Python version issue.
2. Checked Home Assistant core: requires Python >= 3.14.2, pins whoisdomain==2.20260806.3,
   calls `query(..., whoisOnly=True)`. Decision: raise minimum to 3.11 (3.10 EOL Oct 2026).
3. Branch `ci-ruff-py311` (#74): ruff pinned, no --fix, migrated comments (incl. renamed rule names
   in 0.17.8), py311 target, matrix 3.11-3.14. Added basic live lookup of google.com (user: avoid
   extensive live tests, whois servers rate limit).
4. Local live test failed: company TLS-inspecting proxy CA certs lack critical basicConstraints,
   Python >= 3.13 strict X.509 rejects them; httpcore2 sets VERIFY_X509_STRICT on Linux, so
   SSL_CERT_FILE / truststore injection do not help. Found: rdap client created outside try -> no
   whois fallback, and recreated per query.
5. Branch `rdap-truststore` (#75): fallback fix, client cache, `useTruststore` option (no HA impact),
   registrar name before email, `DataResponse.__repr__`, survey of ~70 domains, raw registrar
   fallback (vCard org, JSContact for .kr), `registrar_iana_id`. Whois fallback on empty registrar: declined.
6. Country of origin: rdap mapping returned the address/phone. Raw data has vCard `cc` (kept when
   redacted), JSContact countryCode, or a country name. Branch `rdap-country` (#76): ISO codes,
   `registrar_country`, generated name table. User bumped version to 2.20261218.1 and started README entry.
7. All three PRs merged. Whois country codes: not now.
8. Created docs/planning on branch `docs-planning`.
9. Analyzer code review (report only). Found among others: oneTld strips Indic vowel signs (source of
   15 mangled ZZ keys), quoted values and 'NULL' text in the db, no cache expiry, broken retry loop, vtmp/ in git.
10. Right-to-left domains: branch `idn-rtl` (#78): bidi cleanup + IDNA2008 for all lookups, whois always
    gets punycode (user decision), rdap for unicode domains. Merged.
11. Branch `zz-cleanup` (#79): 18 dead duplicates, 15 mangled keys removed, .in servers -> whois.nixiregistry.in. Merged.
12. Branch `analyzer-fixes`: review fixes. While testing found that IANA changed its site layout (list
    columns, detail pages): the crawler could not build a db any more; parsing now by header name / label,
    old and new layout. Full rebuild tested in a scratch dir (TLS workaround only in the test wrapper).
13. User found the IANA json export (data.iana.org/TLD/v1/tlds.json) and the txt list. Compared with the
    scraped db: identical data (rdap urls keep their trailing `/`). Crawler rewritten to use the json
    (one download instead of ~1600 pages), txt as cross-check; beautifulsoup4 dropped.
14. Analyzer branch pushed, CI green (run 50301218040). Makefiles reviewed: PyPI + GitHub release
   already on tag; Docker push still manual (Docker Hub has only `:latest`, 2026-08-05; the
   `whoisdomain-VERSION` tag of make was a separate repo name, never pushed). Branch
   `ci-docker-release`: docker job (wait PyPI, smoke test, multi-arch push :TAG + :latest).
   Local docker build blocked by TLS proxy (alpine CDN), so untested locally.
15. actionlint clean. Proxy workaround: BuildKit secret `cacert` (optional, not in image),
    `CACERT=` in Makefile.docker. Local smoke test found bug: `-j` crashed on `updated_date`
    (datetime) -> `json.dumps(default=str)`. Published 2.20260806.3 image also fails behind proxy
    (rdap client outside try, fixed in #75). Smoke test would have blocked the release.
16. Docker PR #80 rebased (Spec/Tests numbering clash with #78/#79), merged, master CI green.
    analyzer-fixes rebased on master: analyzer Spec S8 -> S10, Tests T25-T32 -> T28-T35.
17. Branch `makefile-cleanup` (on analyzer-fixes): CI lint job adds ruff format --check and mypy --strict
    (both pass); removed Makefile.pypi, Dockerfile-test, bin/testTestPyPiUpload.sh, bin/OLD/upload_*,
    testdocker / testdockerTestdata (used images make never built) and dockerPush. bin/test.sh found
    stale (45/48 diffs, does rdap): not added to CI.
18. #80, #81 (squash), #82 merged, master CI green. Branch `makefile-toplevel`: make check/format/mypy
    use pinned ruff 0.17.8 / mypy 2.5.0 in venv, scope whoisdomain/ only (as CI), Makefile.inc picks
    lowest python3 >= 3.11 (line from analizer/Makefile); t2 target and rl-secure cleanup removed.
19. #83 merged, master CI green. Crosscheck Spec/Plan/code: code matches S1-S10. Found: tracked
    work/version is stale (2.20260805.2), release workflow has no tag == version.py check before PyPI,
    `--Version` / `--SupportedTld` long options never match. Plan.md rewritten, docs/Docker.md updated
    (version tags, arm64, local CACERT build), Handover.md rewritten.
20. #84 merged. Branch `version-checks`: release build job fails early when tag != version.py, checks
    wheel/sdist names; `--Version` / `--SupportedTld` fixed; tests/ci_cli.py in CI (fails on old code).
    Found: `-I` / `--IgnoreReturncode` has no handler.
21. #85 merged. User: `make test` runs 20+ min, keep out of CI (saved in memory). Branch `ignore-returncode`:
    `-I` / `--IgnoreReturncode` now handled; offline CI test with a fake whois exiting 2 (test2.py).
22. #86 merged. Branch `work-version`: work/version untracked, version.py single source (build.sh,
    testLocalWhl.sh, Makefile.docker via PKG_VERSION); build.sh writes version.py in ruff format.
    Repo-wide review started (library code; hygiene/packaging/docs).
23. Repo review (2 agents): 18 findings R1-R18 in Plan.md. User: fix privacy filter, date offset; asked if
    a leading "-" is permitted: no (RFC 952/1123, IDNA2008; IANA TLDs letters or xn--). Branch
    `review-fixes` (on work-version): S11.1-S11.3, tests/ci_parse.py in CI. Found: on non-UTC hosts master
    shifts offset dates (incl. google.com) by the host offset.
24. #87 merged before #88 (stacked PR) -> #88 landed on work-version only; cherry-picked as #89, merged,
    master CI green (8eff422). Handover written for /clear.

Working notes: Claude's gh is read-only and has no GitHub SSH key; user pushes via git SSH and
opens PRs in the browser. Files for the user go in ./tmp (gitignored).

## After /clear: README release notes
- Branch readme-release-notes (from master 41e40d6): README 2.20261218.1 entry gets the fixes of #80, #85, #86, #89
  (privacy filter, UTC dates, invalid domain error, -j, --Version/--SupportedTld, -I, tag check, Docker image).
- Plan.md: README item ticked. Next: release tag when user says so.

## Release 2.20261218.1
- README PR merged (#91). Tag 2.20261218.1 pushed by user: build, PyPI, GitHub release ok; Docker job failed:
  wait step found the version (retry 1), the docker build 20 s later got a stale PyPI index (CDN).
- User re-runs the failed job. Branch docker-pypi-retry: Dockerfile pip install retry 6 x 30 s (S8.10, T46),
  tested locally (good version builds, 9.9.9 fails after 6 tries).
- Re-run (attempt 2) succeeded: Docker Hub 2.20261218.1 + latest, amd64 + arm64; PyPI and GitHub release ok (T25 pass).
- #93 merged (Dockerfile retry). CI rule: 7 releases, 4 artifacts, none older than 14 days: no cleanup.

## After /clear: R13, R8, R12 (branch pkg-deps-fixes)
- User: start a PR with R13, R8, R12. Handover commit of docs-after-release (never pushed) cherry-picked in.
- R13: pyproject whodap>=0.2.0 (0.1.16 needs httpx, code uses httpx2), extra `redis`; CI test job installs only
  `pip install .`. First try put the extras table above `license` -> hatchling error; moved below [project].
- R8: static "RedisCache" removed from `__all__` (already added when redis is importable).
- R12: iq server leading space removed (whois.cmc.iq does not resolve today). cf: whois.dot.cf refuses
  connections; added Freenom-style `Domain name:` pattern + `extend: com` (without it: KeyError 'status').
- tests/ci_package.py (T47-T50): master fails 6 checks, branch all ok. Clean venv: all offline CI tests pass.

## R4-R7 (branch review-r4-r7)
- #94 (R13, R8, R12) merged; CI green on 3.11-3.14 with `pip install .` only.
- User chose for R4: unknown date -> None + warning, option `strictDates=True` keeps the exception (cli sets it).
- R5: quota/error/empty answers not cached, also ignored when found in cache; DBM json [time, data] with expiry
  (old entries = expired), Redis `ex`. R6: `dataclasses.replace(pc)` in q2. R7: flag `partialAfterTimeout`.
- tests/ci_lookup.py (T51-T54): every section fails on master, all ok on branch; testdata parse identical (T55).
- User asked: add the README to Docker Hub on publish -> Plan item (dockerhub-description, token scope), own PR.
- Found: `WhoisExceptionError` not exported from the package (test imports it from whoisdomain.exceptions).

## Docker Hub README (branch dockerhub-readme)
- #95 merged (R4-R7). Branch dockerhub-readme rebased onto it.
- New workflow dockerhub-description.yml (dispatch + call), peter-evans/dockerhub-description v5.0.0 pinned,
  README size check, url completion, short description; release calls it after the image push (S8.11, T56-T57).
- Token scope of DOCKERHUB_TOKEN unknown: optional secret DOCKERHUB_DESCRIPTION_TOKEN takes precedence.
- #96 merged; user ran "Docker Hub description" by hand: green, Docker Hub page shows README (T56 pass).

## R14-R15 (branch ci-packaging)
- #98 docs merged; #97 (old pkg-deps-fixes branch, opened by mistake) closed; 18 merged remote branches deleted by user,
  v1-maintenance / v2-dev kept.
- CI: push only master + pull_request + dispatch, concurrency (no cancel on master), job `package` (build, twine, wheel
  contents); stubs types-requests / types-python-dateutil / python-dateutil dropped (no use in whoisdomain/).
- Release: timeouts, twine check, GitHub release needs PyPI, notes = README `## <version>` section.
- Dockerfile: python:3.14.11-alpine3.25@sha256 (= 3.14-alpine today), installs only whoisdomain==VERSION; local build ok.
- pyproject: classifiers; excludes removed, sdist/wheel lists identical. dependabot: docker + /analizer.

## ZZ updates (branch zz-updates)
- #99 merged (R14-R15). IANA rechecked: jo whois.nic.net.jo (2026-08-17), bh + xn--mgbcpq6gpa1a whois.bhregistry.bh
  (2026-09-28), helsinki / juniper / xihuan status FORMER.
- whois.bhregistry.bh answers ICANN format (Tucows): extend com parses all fields; saved as testdata/register.bh.
- whois.nic.net.jo resolves but port 43 times out from here: set with extend com, unverified (T64).
- tests/ci_package.py checkIanaUpdates (T63): master fails 7, branch ok.

## Python 3.15 (branch ci-python315)
- #101 merged. Dependabot #100: Docker base python 3.14.11 -> 3.15.2-alpine3.25 (first docker dependabot PR).
- User: test 3.15 and if it works add it to CI. Offline CI tests in the #100 image: all ok (T65).
- Branch ci-python315: matrix 3.11-3.15, live lookup on 3.15, classifier. Merge #100 after this one.
- Dependabot #100 and #102 (same bump) merged before this branch; first push of ci-python315 did not reach GitHub.

## Small fixes for the next release (branch small-fixes)
- #103 merged (CI 3.15, T66 pass). User listed open items; asked to put item 3 (small code fixes) in the next release.
- whodap 0.2.1 source: dates naive / aware / string; ldhName as sent (Verisign upper case) -> R10 confirmed.
- Found more: remoteQ2 discarded `ParameterContext.from_json()` (child used defaults), `d.__dict__` on None.
- Date ambiguity (dd/mm vs mm/dd) left out: needs per-TLD data.
- tests/ci_fixes.py (T67): master fails every section except the restart (Linux: ECONNRESET, already handled).

## Release 2.20261218.2 (branch release-2.20261218.2)
- #104 merged. version.py 2.20261218.2, README `## next release` -> `## 2.20261218.2` (+ Python 3.15, Docker, release
  notes lines), docs/Docker.md example version. Notes extraction (release step command) gives the section.

## Release 2.20261218.2 done
- #105 merged, user tagged 3f4f37a. Run 50404415447: build, PyPI, Docker (+ Docker Hub description) ok;
  "Create GitHub release" hung in actions/checkout, cancelled by timeout-minutes 10; user re-ran failed jobs (attempt 2) ok.
- Checked: PyPI 2.20261218.2, Docker tags amd64 + arm64, image -V 2.20261218.2 / Python 3.15.2 / whodap 0.2.1,
  Docker Hub page has the section, GitHub release latest with 2 assets, notes = section (T62 pass).
- CI rule: 8 releases, no artifact older than 14 days -> nothing to clean.
- Follow-up branch after-release-2.20261218.2: blank line before the notes link, README next-release section.
