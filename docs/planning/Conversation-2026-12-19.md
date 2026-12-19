# Conversation 2026-12-19

## Repo cleanup R16 (branch repo-cleanup)
- #106 merged (after release). User: cleanup as proposed, and remove Future.txt too (whois is dying, no investment there).
- Removed: test.db, sqlitekvstore.py-xx, pylint.txt, TODO, CLAUDE_TODO (points moved to Plan.md), t1.py, t2.py, test1.py,
  testProc.py, Future.txt, bin/jj.sh, bin/test.py, bin/test_adjust.py, tests/Makefile + legacy tests/ scripts, whoisdomain-memory-soak/.
- Kept test3.py: main() is simplistic unless argv[0] is test2.py, so test3 tests the cli mode (proposal was wrong there).
- Makefile.tests: test1 target removed.

## Dead code (same branch, before the PR)
- User: inspect, remove dead code before the PR. vulture (60%) + eradicate on whoisdomain/.
- Removed: tldDb/groupers.py (never imported), WhoisRdap.fld, main.showAllCurrentTld, DataContext.originalDomain,
  -H/--having (getopt accepted it, nothing used it), the TODO string after usage(), commented imports/code, CLAUDE notes.
- IgnoreStringsAdd was unused inside the package: exported (with IgnoreStrings) like its None/Quota siblings.
- Checks: ruff, mypy, all offline CI tests, testdata parse identical to master, -r usage, -H rejected.

## Parser regression in CI (same branch)
- User: put the CI fix in too -> asked which; answer: parser regression.
- Old outputs: 7 of 53 identical (old field set/order, dates in host time from the R2 bug); 3 domains had no output.
- Output is deterministic (repeat, TZ=America/New_York). bin/test.sh rewritten (offline, temp dir, exit code, --update),
  all 56 outputs regenerated, generators use --whoisOnly, CI step added. Broken regex test: 12 domains fail, exit 1.
- Baseline keeps known parser bugs (amnic.net statuses / name servers): noted in Plan.md.
- PR #107 CI: parser regression failed on www.turkiye.gov.tr only: the expected output had my absolute testdata path
  (www stripped -> no testdata for turkiye.gov.tr -> error message with path). bin/test.sh now replaces the path by
  <testdata>; checked from another checkout folder.

## amnic.net parser bug (branch amnic-parser)
- #107 merged (CI green, T72). Cause: cleanup strips trailing spaces, so "Name Server: " becomes "Name Server:\n";
  com patterns `Name Server:\s*(.+)` / `Status:\s?(.+)` then took the next line (up to "DNSSEC: signedDelegation").
- First fix ([ \t]* only) broke .nl registrar (value on the indented next line): regression test caught it.
- Final: `_VALUE` = same line or indented next line, for domain_name / registrar / registrant_country / name_servers /
  status in ZZ["com"]. Only amnic.net output changes. Test in ci_parse.py (master fails 2).

## R17 docs (branch docs-r17)
- #108 merged. Pages off (API 404) -> docs/index.html, _config.yml removed.
- usage(): 7 undocumented options added, examples without tests/ok-domains.txt, --help added, -h exit 0 (was 1),
  getopt error message shown, exit 2. ci_cli.py checks exit codes (master fails).
- Usage.md, Features.md, whoisdomain-cli.md rewritten for v2 (live rdap google.com via useTruststore: local proxy);
  Updates.md -> README for 2.x; Authors.md link ../Historical.txt; README v2 / dependency / Python lines.
- Found: rdap registrant 'REDACTED FOR PRIVACY' with withRedacted=False; stdbuf missing breaks whois fallback. In Plan.

## Full history in docs/Updates.md (branch updates-history)
- #109 merged. User: Updates.md must have the full history, so the README can later keep only the last 2 releases.
- The 8 released 2.x sections copied from README to docs/Updates.md (identical); README release procedure: also copy
  the section to docs/Updates.md. Release workflow unchanged (notes from README).

## rdap redacted registrant (branch rdap-redacted)
- #110 merged. Cause: the redaction filter drops whois lines only; rdap mapping took values as they came.
- Fix: isIgnoredValue() shared (moved from whoisParser); rdap mapping drops placeholder contact values unless
  withRedacted; _rdap_ raw. Live: google.com next field was 'REDACTED REGISTRANT', cloudflare.net 'DATA REDACTED'
  -> both added to IgnoreStrings. Parser regression unchanged (56/0).

## "stdbuf" error (branch stdbuf-fallback)
- #111 merged. The code already used stdbuf only when on PATH. Real cause: the whois cli is not installed here;
  uutils stdbuf reports that as "failed to execute process", exit 127 (without stdbuf: FileNotFoundError).
- Fix: look up the whois command before running -> WhoisCommandFailedError "whois command not found ...";
  FileNotFoundError mapped to the same. Test in ci_fixes.py (master fails 2).

## R18 bug template (branch bug-template)
- User asked to start R18 before #112 was merged ("too early"): branch made from local master, which was stale
  (3b42137); rebased on origin/master d04552a after #112 merged (fetch over https).
- bug_report.md: GitHub default boilerplate (browser, smartphone) replaced: domain + command, output, expected,
  raw whois (`-p --whoisOnly`), versions. First draft named `-R` for raw output: -R is Ruleset, fixed.
- #113 merged; master CI green on f0353d8. Local master reset to origin/master.

## README trim (branch readme-trim)
- README keeps 2.20261218.1, 2.20261218.2 and "next release"; 2.20260709.1 - 2.20260806.3 removed (checked identical
  in docs/Updates.md first). Release procedure text: drop the oldest section at each release. Typo "avalable".
- #114 merged. User asked for the open items by size; then: quick wins (stale docs, build.sh, `is True`) + analyzer in CI.
  User: Home Assistant notice later; mail to IT sent (proxy CA); mail to dot.cf sent; .jo server dead (resolves,
  no answer).

## Quick wins (branch quick-wins)
- bin/build.sh, bin/testLocalWhl.sh, `make build` removed (release via tag workflow).
- 29 `is True` / `is False` -> truthiness; all typed bool (pc fields, globals, pathlib is_dir/is_file, reply status).
  Lint, mypy, offline tests, parser regression 56/0 green.
- analizer: ruff 0.17.8 flagged RUF201 (rule codes in selectors, preview) 113x in its pyproject; auto-fix produced a
  mix of names and prefixes -> RUF201 ignored instead. mypy --strict: 16 errors, return annotations added,
  createTable* returned doSql's Any. New CI job lint-analyzer.
- Stale docs: T25 pass, T46 duplicate removed, user notes on .cf / .jo / IT / HA.

## Cache thread-safety test (branch cache-thread-test)
- #115 (quick-wins) merged. Next by size: test for S3.2 (rdap DNSClient created once per trust mode, thread-safe).
- tests/ci_fixes.py checkRdapClientThreads: fake slow `whodap.DNSClient.new_client`, 16 threads behind a Barrier
  call `_getClient`. Checks: one creation, same client, reuse, own client per trust mode, failed creation not cached.
  Mutation: `_CLIENTS_LOCK` removed -> 6 checks fail. Already in CI (lint.yml runs ci_fixes.py).
- vtmp/ venv broken (python3.11 gone from host): used a scratch venv (python3, ruff 0.17.8).
## Lazy whodap import (branch lazy-whodap)
- User pushed cache-thread-test (#116 open). Asked risk/gain of the lazy TLD table: measured import 220-330 ms,
  TldInfo.init ~19 ms (60% domainToAscii), whodap + httpx2 45-70 ms, tld package ~30 ms -> lazy TLD table skipped,
  lazy whodap done instead (user).
- whois_rdap: whodap imported inside _makeClient, TYPE_CHECKING import for annotations. Import 121-147 -> 92-98 ms.
- #116's test patched `whois_rdap.whodap`: extra commit on cache-thread-test patches `whodap.DNSClient` directly
  (works before and after), so no stacked PR; both PRs based on master.
- Test ci_package.checkLazyWhodap (subprocess, fresh import). Fails on master code. Live rdap google.com ok (truststore).
- #116 merged (with c540236). #117 conflicted in planning docs: rebased on master, both entries kept.

## Lazy tld import (branch lazy-tld)
- #117 merged (CI green on 3.11-3.15; PR showed BLOCKED until approval). User: do the lazy tld import.
- tld used only for withPublicSuffix (get_tld). TLD_LIB_PRESENT via importlib.util.find_spec; import inside the
  withPublicSuffix branch; unused module-level TLD_LIB_PRESENT in processWhoisDomainRequest removed.
- Measured honestly: `import tld` after whoisdomain = 8-13 ms (median ~10), 31 modules; whole-import timing too noisy
  on this host. Earlier "~30 ms" estimate was the -X importtime cumulative incl. shared stdlib (urllib, http.client).
- Tests: fresh import without tld; www.google.com.tr offline with withPublicSuffix -> com.tr (same as master).

## rdap 429 backoff (branch rdap-429)
- #118 merged (CI green, master run green). whodap 0.2.1 raises RateLimitError on 429, no retry, Retry-After not exposed.
- User chose: hybrid (per-TLD cooldown, straight to whois; rdapOnly retries with backoff) + read Retry-After
  (our own httpx client with a response hook in both trust modes).
- Values: cooldown Retry-After / 60 s, max 3600 s; rdapOnly retries 2 (1 s, 2 s or Retry-After), no wait > 10 s.
- tests/ci_rdap_429.py over httpx2.MockTransport with a fake clock; new CI step. Mutations caught (hook 6, cooldown 5).
  Test bug found: `whoisdomain.DataResponse` annotation (not exported) only worked on 3.14 (lazy annotations).
- README next-release notes added for 429 and for the lazy imports (#117, #118 had none).

## Analyzer rerun (branch analyzer-rerun)
- #119 merged. Analyzer `make` failed behind the proxy: truststore.inject_into_ssl() not enough (urllib3 sets
  VERIFY_X509_STRICT on its own context) -> osTrust.OsTrustAdapter with a truststore SSLContext. DB rebuilt (2.5 min).
- investigateTld output ~ same as August. Gap: known ZZ tlds are passed over silently -> new report_stale_servers.
  Result: 0 of 160 _privateRegistry have IANA whois; 86 ZZ servers NXDOMAIN (42 whois.nic.google, 34 more IANA "-",
  10 IANA also dead); gi/sc/win fixed after port-43 check.
- User mid-turn: add the IANA special-use list as reserved with RFC number. Asked: user chose new WhoisReservedDomainError
  and marking the dead rdap-only tlds private registry. Special-use CSV URL 404s: analyzer reads the xml registry.
- tests/ci_tlddb.py + CI step; README notes.

## 10 dead tlds (branch dead-tlds)
- #120 merged. Rechecked: local resolver (192.168.122.1, VM bridge) gave NXDOMAIN for whois.nic.mw and whois.sx;
  public resolvers resolve them and both answer on port 43 -> kept. The 81 of #120 rechecked on 1.1.1.1 / 8.8.8.8 /
  9.9.9.9: all NXDOMAIN, so #120 stands.
- Private: aco, gdn, gea, gop, iq (+ xn--mgbtx2b, عراق), fj (iana server refuses), gq (dominio.gq: "no whois server").
- Analyzer: public resolvers in the resolve check; private entries no longer printed as "# MISSING".
- nic.mw testdata not added: personal e-mail address in the answer.

## dead-tlds CI + lint fix (#121, #122)
- #121 CI: lint red, ruff E501 at tld_regexpr.py:2346 (161 > 160) on 2366e36; fix 6750d5d was local only (ahead 1).
- User merged #121 meanwhile -> master CI red. Branch sx-comment-length from master, cherry-pick -> #122,
  CI green (8 jobs); merged, master CI green on 70066dd. Local dead-tlds + sx-comment-length deleted.
- Local system ruff 0.17.2 reports 10 other errors; CI pin 0.17.8 passes: use the venv / pinned version.
- Docs update on branch docs-after-122 (Plan, Handover).

## getopt -> argparse (branch cli-argparse, S25)
- #123 docs merged, CI green. Plan for argparse in the plan sidebar; user: "Start the plan", open decisions A-C
  not answered -> recommended options taken (A error exit 2, B no positional, C argparse help).
- Found: -D never added the directory to `dirs` (did nothing); fixed. Pre-existing, not fixed: -R prints function reprs,
  -f skips non-.txt files silently.
- main() split (runPrintAndExit, setGlobals, runFiles) for ruff complex-structure; ruff 0.17.8 + mypy clean.
- Baseline vs branch outputs compared (T98); ci_cli.checkArgparse fails on master main.py (-D rc 1).
- #124 CI green (8 jobs; checkArgparse ok on 3.11-3.15), merged; master CI green on ffee674.
- Docs update on branch docs-after-124 (Plan, Handover).
