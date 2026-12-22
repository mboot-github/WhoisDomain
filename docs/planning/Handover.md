# Handover (snapshot 2026-12-22, after #164, with branch release-2.20261222.1)

## State
- master = 600f434 (#164 rdap scan + registrar fallback), after #163 (small fixes), #162 (registrar_iana_id), #161 (test domains + bg / dz / sa rules), #160 (docs), #159 (ac.uk layout), #158 (docs), #157 (liveTestCheck), #156 (docs), #155 (.公益 / .政务), #154 (docs), #153 (td unreachable), #152 (docs), #151 (sg IDN tlds), #150 (docs), #149 (kz layout), #148 (docs), #147 (sg / bg dnssec + Plan split), #146 (docs), #145 (hk dnssec), #144 (docs), #143 (hkirc rate limit = quota), #142 (docs), #141 (香港 test domain), #140 (docs), #139 (whois refused / reset), #138 (docs), #137 (unicode tld keys removed), #136 (docs), #135 (empty second merge of #134), #134 (other rdap-only tlds private), #133 (docs), #132 (rdap-only Donuts tlds private), #131 (docs), #130 (ZZ servers vs IANA), #129 (docs), #128 (cli -R with a domain), #127 (docs), #126 (cli -R / -f), #125 (docs), #124 (cli argparse), #123 (docs), #122 (.sx comment line length), #121 (dead tlds), #120 (analyzer rerun), #119 (rdap 429), #118 (lazy tld), #117 (lazy whodap), #116 (rdap client thread test), #115 (quick wins), #114 (readme trim), #113 (bug template), #112 (whois cli missing), #111 (rdap redacted), #110 (Updates history), #109 (R17 docs), #108 (amnic.net parser), #107 (repo cleanup + parser regression), #106 (after release), #105 (release 2.20261218.2), #104 (small fixes), #103 (CI 3.15), #102 (Docker python 3.15.2), #101 (ZZ updates), #99 (R14-R15), #98 (docs), #96 (Docker Hub README), #95 (R4-R7), #94 (R13, R8, R12). CI green.
- Released 2.20261218.1 (tag on f55c33e = #91): PyPI, GitHub release (whl + tar.gz), Docker Hub
  `mbootgithub/whoisdomain:2.20261218.1` = `:latest`, amd64 + arm64 (T25 pass). First Docker job failed on a
  stale PyPI CDN index; re-run (attempt 2) ok; #93 adds the retry for the next release.
- #92 = README branch merged a second time, empty diff.
- `whoisdomain/version.py` = 2.20261222.1 (release PR; not tagged yet), last released 2.20261218.2. Next release: new version + rename the README section. bin/build.sh is gone: edit version.py in the release PR.
- CI rule checked after release: 7 releases, 4 artifacts, none older than 14 days -> nothing to clean.
- Docker Hub page shows README.md (workflow dockerhub-description.yml, by hand and after each release; T56 pass).
- Released 2.20261218.2 (tag on 3f4f37a): PyPI, GitHub release (notes = README section), Docker Hub :2.20261218.2 =
  :latest (Python 3.15.2), Docker Hub page. The GitHub release job hung once in checkout; "Re-run failed jobs" fixed it.
- #121 dead tlds merged: 8 dead-whois tlds private (S24.3), analyzer public resolvers (S10.12), testdata nic.sx.
  It went in with lint red (fix commit 6750d5d not pushed); #122 carried the fix, master CI green on 70066dd.
- #124 cli: argparse instead of getopt (S25, T95-T98): -D fixed (did nothing), repeatable -f/-d/-D deduplicated,
  exit 2 for --rdapOnly + --whoisOnly and words without an option, argparse help in docs/whoisdomain-cli.md.
  Open decisions A-C were not answered: recommended options taken (A exit 2, B no positional domain, C argparse help).
- #126 cli fixes (S26, T99-T101): `-R -d <tld>` prints the regex / finder arguments (finders.describe sets `rule`,
  `ignoreCase` in the function `__dict__`), IGNORECASE only when the rule ignores case; `-f` reads any file name,
  `.txt` filter only for `-D` (sorted); `-f <dir>` exit 101. Open question (IGNORECASE suffix) not answered: that choice taken.
- #128 cli -R (S27, T102-T104): `-R -d google.com` -> `# google.com -> com` + com rules; any case; co.uk, IDN
  (nic.рф -> xn--p1ai); unsupported tld: message on stderr, other -d still shown, exit 1. rulesetKey() in main.py.
  filterTldToSupportedPattern no IndexError on one label. Open questions not answered: defaults taken (header only when
  the name differs from the tld, exit 1 not 101).
- #130 ZZ servers vs IANA (S28, T105-T108): analizer/serverDiff.py (CNAME chains, classes A-E, `--live` port 43).
  42 tlds moved to IANA's server (old one: "tld not supported" / "does not exist" / timeout), gf / mq -> AFNIC (extend fr),
  101 same-backend tlds use the IANA name, 5 kept (sd, xn--55qw42g, xn--zfr164b, xn--ses554g, xn--yfro4i67o).
  README "next release" has the -R / -f and server lines.
- #132 Donuts (S29, T109-T111): live check 236 tlds on whois.donuts.co (+3 on whois.identitydigital.services) all
  "TLD is not supported." -> `{"_privateRegistry": True}` with comment `# donuts: ...`; `_donuts` kept; charity /
  foundation / gives keep whois.nic.<tld>; gi on identitydigital still answers. ci_tlddb.checkDonutsRdapOnly. CI green.
- #134 other rdap-only (S30, T112-T114): 134 tlds live; 127 private (11 "not supported", 114 port 43 timeout / refused
  on gmo / nic.br / 213.248.243.x, desi EBERO, versicherung empty) + 7 unicode alias keys; kept cd et sl za uk kred
  health (testdata added, 69/0). ci_tlddb.checkRdapOnlyRest. CI green. Now no tld without IANA whois has a dead ZZ server.
- #137 unicode keys (S31, T115-T118): 118 unicode ZZ keys removed (all had a punycode key); the data they won with
  moved into the punycode entries (台湾 / 台灣 server twnic, հայ / ישראל / امارات / ایران extend am / co.il / ae / ir,
  网址 keeps knet: IANA's server port 43 timeout). tldInfo._initOne: the ZZ punycode entry wins whatever the key
  order; an external dict with a unicode key still overrides. Only real change: онлайн -> whois.nic.xn--80asehdb.
  ci_tlddb.checkUnicodeAliasKeys. CI green. ZZ: 1531 keys, 606 private, 1526 tld entries.
- #139 refused / reset (S32, T119-T121): user's make test gave FailedParsingWhoisOutput for hkirc.hk / registry.hm /
  tld.sy. Cause: whoisCliInterface cut "connect: Connection refused" / "fgets: Connection reset by peer" out of the cli
  output and parsed the header (since 2023). Now WhoisCommandFailedError "whois server did not answer (<reason>)"
  when nothing but cli lines (header, connect: / fgets: errors) is left; an answer before a reset is still parsed.
  ci_lookup.checkRefusedReset. Live: hm 43 refused (80/443 timeout), sy 43 refused (80/443 open, ok on 2026-12-19),
  hk = hkirc rate limit (resets after 1-2 quick queries).
- #141 香港 (S33, T122-T123): xn--j6w193g `_test` = xn--blq35eru2b4ynehd87sxlz.xn--j6w193g (香港互聯網註冊.香港, live
  record, testdata); hk domain_name `Domain Name:\s+(\S+)` (line goes on with "Bundled Domain Name"). bin/test.sh 70/0.
  #141 was first "blocked" on GitHub (all checks green); merged on a second try.
- #143 hkirc quota (S34, T124-T125): QuotaStrings "time before starting another enquiry" -> WhoisQuotaExceededError,
  not cached (ci_lookup.checkCache); testdata/hkirc.hk now a real answer (was the rate-limit text).
- #145 hk dnssec (S35, T126): whoisParser._doDnsSec: empty value after `DNSSEC:` -> next non-empty line; parts split
  on "/" (bundled "signedDelegation / signedDelegation"). Only the 2 hk testdata outputs changed (True).
- #147 sg / bg (S36, T127-T128): whois.sgnic.sg answers in the ICANN layout (live answer parsed to None before);
  ZZ["sg"] extends com + `Registrant Name:`; testdata/sgnic.sg = live answer 2026-12-21. `DNSSEC: active` (.bg)
  counts as signed, `inactive` / `unsigned` False (ci_parse.checkDnsSecWording). docs/planning: Plan.md = open items
  only, finished items in Done.md. Crosscheck 2026-12-21: S36 = code, bin/test.sh 70/0, dnssec True in 15 outputs.
- User's `make test` 2026-12-21 (T121 pass): hm / sy refused, hk reset -> WhoisCommandFailed. Timeouts gp, ir, pf, ws,
  jo; sx DNS failed once; td "Network is unreachable" without "(reason)" text. Scan for name None / no dates found kz.
- #149 kz (S37, T129): whois.nic.kz pads keys with dots ("Domain created.........:") and added `Expiration date`;
  ZZ["kz"] rewritten, testdata/nic.kz = live answer; bin/test.sh 71/0. Crosscheck 2026-12-21: S37 = code.
- #151 sg IDN (S38, T130-T131): xn--yfro4i67o -> whois.zh.sgnic.sg (whois.sgnic.sg: "must end with .sg"); own
  `_test` for both sg IDN tlds (联合早报.新加坡, தமிழ்.சிங்கப்பூர்); both parse fully with the S36 sg rules.
  testdata only for the zh domain (ta registrant = private person). bin/test.sh 72/0. Crosscheck 2026-12-21: S38 = code.
- #153 td (S39, T132): "connect: Network is unreachable" without answer -> WhoisCommandFailedError "did not answer
  (Network is unreachable)" like S32; refused / reset named first when several. Crosscheck 2026-12-21: S39 = code.
- #155 公益 / 政务 (S40, T133): xn--55qw42g / xn--zfr164b -> IANA server whois.nic.<tld> (CNAME whois.ngtld.cn, CNNIC);
  whois.conac.cn still answers but stale (nic.<tld> updated 2024-10-15, expiry 2025-11-13). `_test` nic.<tld> (no
  other registered domain found). testdata nic.xn--zfr164b; bin/test.sh 73/0. Crosscheck 2026-12-21: S40 = code.
- #157 liveTestCheck (S41, T134-T136): bin/liveTestCheck.py queries every non-private tld's own `_test` + testdata/
  DOMAINS.txt, whois only, flags None / no name / no dates / errors (exit 1), lists timeouts / refused / reset.
  bin/whois43.py = port 43 stand-in for the cli (JPRS `/e`). First run: 540 domains, 503 ok, 6 real findings (Plan.md:
  ac.uk parser, test domains vg / tw / spb.ru / com.ru / xn--ygbi2ammx). T136 commit missed the merge: in docs-after-157.
- #159 ac.uk (S42, T137): whois.nic.ac.uk (CentralNic) answers in the ICANN layout; ZZ["ac.uk"] extends com now
  (old block rules removed); testdata imperial.ac.uk; bin/test.sh 74/0. gov.uk (extends ac.uk) still open (S42.2).
- #161 (S43, T138-T140): own test domains vg / tw / com.ru / bg, sa, ps IDN; com.ru / spb.ru -> whois.flexireg.net; gov.uk
  private (no server left); bg / dz / sa rules fixed, their IDN tlds extend them. bin/test.sh 80/0.
- #162 (S44, T141): whois fills registrar_iana_id (rule in `com`).
- #163 (S45, T142-T145): Flexireg redacted text + 4 zones, mw extends cz, EXTRA_RDAP_SERVERS (sd sy td),
  own `_test` for th / հայ / سورية / ایران / 12 India IDN tlds. bin/test.sh 81/0.
- #164 (S46, T146-T147): 9 more EXTRA_RDAP_SERVERS, only where whois fails or gives less;
  S47 / T148: registry answer kept when the registrar's rdap server fails (whois_rdap._clientClass).
- User (2026-12-21): second-level zones of some countries (ac.uk, gov.uk, com.ru, spb.ru) have their own whois
  server: look for it before calling a test domain gone (memory second-level-whois-servers).
- User (2026-12-21): whois timeouts can be per-source-IP rate limiting; some servers say "try again" without a time
  limit, so no hard rate-limit rules. Never mark a tld dead on a timeout alone; prefer rdap where it behaves better.
- Remote branches: master, v1-maintenance, v2-dev (kept); cli-r-f-fix / cli-ruleset-domain / zz-server-diff / donuts-rdap-only / docs-after-132 / rdap-only-rest / docs-after-135 / unicode-alias-keys / docs-after-137 / whois-refused-reset / docs-after-139 / hk-idn-test-domain / docs-after-141 / hkirc-quota / docs-after-143 / hk-dnssec / docs-after-145 / sg-bg-dnssec / docs-after-147 / kz-layout / docs-after-149 / sg-idn-servers / docs-after-151 / td-unreachable / docs-after-153 / conac-idn-test / docs-after-155 / live-test-check / docs-after-157 / ac-uk-layout merged,
  maybe still on remote (user deletes).
  Local: master (stale) + many old merged branches (squash merges, so `git branch --merged` does not list them)
  + this docs branch `docs-after-159`.

## Where work stopped
- Branch `release-2.20261222.1` committed: to push + PR + merge, then the user tags 2.20261222.1 on master.
  Only Python 3.14 on this host: CI covers 3.11-3.15.

## Next steps
Open items are all in Plan.md. First ones:
1. After the tag: check PyPI, GitHub release notes, Docker Hub image + page (T46 in the Docker log); CI artifact rule;
   put `## next release (not yet published)` back in README.
2. .uk whois ends 2027-05-11 (whois.nic.uk banner): make uk / co.uk rdap only before that.
3. Recheck hm / xn--ygbi2ammx (refused 2026-12-22) in some days; still down -> private registry, user decides.
4. Report S47 upstream to whodap (user).

## Open decisions (user)
- Telling Home Assistant maintainers (they pin 2.20260806.3): later (user).
- Waiting: dot.cf answer (mail sent), IT on proxy CA (mail sent). .jo server dead: T64 on hold.
- `make test` (live, 20+ min) stays out of CI (user, 2026-12-18).

## How to run / test
- Parser regression: `bin/test.sh` (PYTHON=<venv python>); after an intended parser change `bin/test.sh --update`
  and review `git diff testdata/`.
- rdap tests without network: tests/ci_rdap_429.py pattern (httpx2.MockTransport + patched whodap.DNSClient.new_client,
  `whois_rdap._sleep` / `_now` patched).
- `make check` / `make format` / `make mypy` do `rm -rf vtmp` and reinstall only their tools: run tests after
  `vtmp/bin/pip install -r requirements.txt`. ruff for files outside whoisdomain/: a scratch venv with ruff==0.17.8.
- vtmp may lack requirements (2026-12-21: whodap missing -> ci_tlddb import error): `vtmp/bin/pip install -r requirements.txt`.
- Root `vtmp/` venv may be missing or broken (2026-12-21: vtmp/bin/python -> missing python3.11; make test rebuilds it with python3.11 on the user's side): `rm -rf vtmp; make mypy`, or a scratch venv:
  `python3.14 -m venv <scratch>/venv; <scratch>/venv/bin/pip install -r requirements.txt ruff==0.17.8 mypy==2.5.0 redis types-redis; pip install -e .`
- Local lint = CI lint: `make check`, `make format`, `make mypy` (venv, ruff 0.17.8, mypy 2.5.0, whoisdomain/ only).
  The system ruff is 0.17.2 and reports different rules: use the venv / pinned version.
- tests/ci_cli.py needs `whoisdomain` on PATH: locally `pip install -e .` in a scratch venv, PATH=<venv>/bin:$PATH;
  run it as `python tests/ci_cli.py` (REPO comes from __file__: a copy elsewhere breaks test2.py paths); checkArgparse uses test2.py + TEST_WHOIS_PYTHON=<repo>/testdata.
- CI tests (offline unless noted), from the repo root with the package importable (`PYTHONPATH=.` or installed):
  `tests/ci_rdap_registrar.py`, `tests/ci_idn.py`, `tests/ci_cli.py` (needs `whoisdomain` on PATH),
  `tests/ci_parse.py`, `tests/ci_package.py`, `tests/ci_lookup.py` (fake whois via `cmd=`), live: `tests/ci_live_lookup.py`.
- Live check (not CI, ~25 min): `vtmp/bin/python bin/liveTestCheck.py --out <scratch dir>` (`--tld REGEX` for a subset,
  `--cmd "python3 bin/whois43.py"` without the cli); exit 1 = something flagged, see `# flagged` at the end.
- Offline whois parse: `TEST_WHOIS_PYTHON=testdata ./test2.py --whoisOnly -d google.com`.
  Compare branches: run that for every testdata domain on master (git archive) and the branch, also with
  `TZ=America/New_York`, and diff.
- Docker behind the company proxy: `make -f Makefile.docker docker_build CACERT=/etc/ssl/certs/ca-certificates.crt`.
- Workflows: `actionlint`.

## Gotchas
- Own https scripts behind the proxy: `truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)` as context; `inject_into_ssl()` + urllib
  still fails (strict X.509). Check a scan with a known good host first.
- testdata is a snapshot: a registry format change (sg 2026) keeps bin/test.sh green while live lookups give None.
- Plan.md = open items only: move an item to Done.md when it is merged.
- Code branch and docs branch both append to Conversation-YYYY-MM-DD.md: merge the docs PR first, then rebase the
  code branch (keep both sections) and the user force-pushes (`--force-with-lease`).
- PR shows BLOCKED / REVIEW_REQUIRED with checks green: user approves + merges.
- Scanning make test output (`./typescript`, script(1) log): strip ANSI codes + CR first; blocks start with
  `test domain: <<<<<<<<<< <domain> >>>`, failures are `Domain: <d>; Exception: ...` lines.
- DNS on this host (192.168.122.1) can give NXDOMAIN where public resolvers answer: check 1.1.1.1 / 9.9.9.9 before calling a server dead.
- Local `master` goes stale (no SSH fetch): branch from origin/master after the https fetch, not from `master`.
- CI runs on pull_request and master pushes only: a pushed branch without PR has no CI run.
- Release: right after PyPI publish some CDN nodes serve an old index; Dockerfile retries (#93).
  `gh run rerun` by the user did not always take: check `attempt` in `gh run view`.
- Claude's gh is read-only, no GitHub SSH key: user pushes; PR via compare URL. Check remote head after push.
- A commit pushed while the PR is being merged can miss the squash (T136, #157): check `git diff <local> origin/master`
  after each merge; carry a missed commit into the next docs branch.
- Before saying "ready for push": `git status -sb` must not show `ahead` after the user's push, and the PR's
  headRefOid must be the local HEAD; else a late fix commit is left out (happened with #121).
- `git fetch origin` (SSH) fails for Claude: `git fetch https://github.com/mboot-github/WhoisDomain.git master:refs/remotes/origin/master`.
- User squash-merges. Stacked PRs: merge the base PR only after the stacked one is merged into it, or
  (simpler) give each PR master as base and rebase with `git rebase --onto origin/master <old-base>`.
- docs/planning Spec/Tests numbers collide between parallel branches: renumber on rebase.
- Company proxy CA lacks critical basicConstraints: Python >= 3.13 rejects it (rdap, pip in containers, apk).
- Tests that query offline must reset the global cache (`doWhoisCommand.CACHE_STUB`), else an earlier answer is used.
- main.py imports domainToAscii from whoisdomain.idnDomain: the package does not export it (mypy --strict attr-defined).
- docs/whoisdomain-cli.md help block = `COLUMNS=100 whoisdomain -h`, indented 4: regenerate after a help text change.
- A server that answers is not proof it is current: compare dates of the same record on both servers (conac.cn stale, S40).
- A second-level zone (ac.uk, gov.uk, com.ru) may have its own whois server and layout; IANA does not list it.
  Extend `com` for an ICANN-layout answer, not the parent tld (its overrides are for the parent's layout).
- Live check of a tld: find a real domain of it first. nic.<tld> / <registry>.<tld> may be blocked ("usage
  restrictions", SGNIC 01044); a server's "must end with .<tld>" error means wrong server, not dead.
- Test data from live answers: no private persons as registrant (public repo); pick a company domain.
- Inherited `_test` (extend com -> google.com) is not a domain of the tld: for live checks use the tld's own
  `_test` from tld_regexpr.ZZ, else nic.<tld> (serverDiff does).
- whois cli 5.6.6 installed on this host since 2026-12-21 (before: none; bin/whois43.py / serverDiff.whois43 via socket).
  Port 43 works behind the proxy.
  Cli behaviour (exit codes, `connect:` lines) is tested with a fake whois shell script (tests/ci_lookup.fakeWhois, `cmd=`).
- whois.hkirc.hk resets the connection after 1-2 quick queries (even 15 s apart): wait > 1 min between live hk checks.
- GitHub may show a PR "BLOCKED" with all checks green: user retries the merge; verify master head before a crosscheck.
- A server that answers "not supported" for every tld (whois.donuts.co): mark the tlds private, keep the `_` meta entry
  (external dicts may extend it). A test that finds marked lines by their comment breaks if the comment text changes.
- Python socket.create_connection raises the LAST address error: "Network is unreachable" = IPv6 (no route here)
  after IPv4 already failed; test IPv4 only to see timeout / refused.
- rdap behind the company proxy: `ParameterContext(useTruststore=True)` (pip install truststore), else CERT_VERIFY_FAILED.
- ZZ keys are punycode only (S31, ci_tlddb checks it): add an IDN tld under its xn-- name, never the unicode name.
- ruff SIM905 flags `"a b".split()` literals: tests/ci_tlddb.words() helper for long tld lists.
- Old backends (uniregistry, tucows, afilias-srs, donuts) answer "Tld not supported" but still print `Domain Name:`:
  check the text, not only the domain line.
- New finder in tldDb/finders.py: call `describe(fn, rule, ignoreCase=...)` before returning it, else `-R` shows only its name.
- Invalid domains now raise `WhoisInvalidDomainError` (base WhoisExceptionError) also for HA (simplistic=False).

## Files to read first
- `docs/planning/Plan.md` (open items only; finished ones in `Done.md`), `Spec.md` (S8 release, S11 parsing), `Tests.md`
- `.github/workflows/create-release-from-tag.yml`, `.github/workflows/lint.yml`
- `whoisdomain/main.py` (cli), `whoisdomain/tldDb/finders.py`
- `whoisdomain/whoisParser.py`, `handleDateStrings.py`, `idnDomain.py`, `doWhoisCommand.py` (cache, R5)
