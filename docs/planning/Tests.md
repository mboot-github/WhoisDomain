# Tests

Each test traces to a Spec item. "CI" = runs in `.github/workflows/lint.yml`.

| Id | Spec | What | How | Status |
|----|------|------|-----|--------|
| T1 | S1.1, S1.2 | package installs and imports on 3.11-3.14 | CI smoke test (`getVersion()`) | pass (run 50284831167) |
| T2 | S1.3 | Home Assistant call path unaffected | `whoisOnly=True` never creates WhoisRdap (code read, `q2()`) | verified |
| T3 | S2.1, S2.2 | ruff clean with pinned version | CI lint job; local `ruff check whoisdomain/` | pass |
| T4 | S2.5 | type check + format | CI lint job: `mypy --strict`, `ruff format --check` | pass local (mypy 2.5.0, py 3.11 target, ruff 0.17.8) |
| T5 | S2.3, S4.1, S4.3 | live lookup google.com: registrar name + IANA id | CI `tests/ci_live_lookup.py` on 3.14 | pass |
| T6 | S2.4, S4.2, S4.3 | registrar from raw: fn, org, structured org, JSContact, nested, missing, malformed | CI `tests/ci_rdap_registrar.py` (8 cases) | pass |
| T7 | S2.4, S5.1-S5.3 | country: cc while redacted, registrar separate, name only, JSContact code/name, unknown, no entity | CI `tests/ci_rdap_registrar.py` (7 cases) | pass |
| T8 | S5.2, S5.4 | `countryToCode`: alpha-2/3, names, accents, aliases, junk | CI `tests/ci_rdap_registrar.py` (17 cases) | pass |
| T9 | S3.1 | rdap TLS failure returns None with rdapOnly, falls back to whois otherwise | local behind TLS-inspecting proxy, no truststore | pass, manual |
| T10 | S3.2 | one `new_client()` for several queries | local, counting wrapper on `DNSClient.new_client` | pass, manual |
| T11 | S3.3 | useTruststore works behind proxy | local query + CLI `--useTruststore -d google.com` | pass, manual |
| T12 | S3.4 | repr shows message | local, SSL failure and 429 visible in log | pass, manual |
| T13 | — | whois parsing unchanged | offline `TEST_WHOIS_PYTHON=testdata test2.py --whoisOnly -d <dom>`, diff vs master | identical, manual |
| T14 | S4.2, S5.1-S5.3 | live survey registrar/country over ~40 domains | `tmp/rdap-registrar/*.py` (not committed) | done 2026-12-18 |
| T15 | S5.4 | generator is stable | `bin/make_country_codes.py \| diff - whoisdomain/strings/countryCodes.py` | pass |
| T16 | S6.1, S6.2 | cleaning + IDNA2008: marks, dots, zwnj, arabic+digit, invalid label | CI `tests/ci_idn.py` | pass |
| T17 | S6.4 | all 34 RTL TLDs detected in 5 written forms (punycode, unicode, with marks, upper+dot, marks in label) | CI `tests/ci_idn.py` | pass |
| T18 | S6.3, S6.6 | whois receives punycode (via TEST_WHOIS_PYTHON error text); simplistic invalid domain | CI `tests/ci_idn.py` | pass |
| T19 | S6.5 | rdap with unicode / marked input (nic.شبكة, nic.موقع, nic.онлайн, www.google.com) | local live, useTruststore | pass, manual |
| T20 | S6.3 | whois testdata regression vs master: only `tld` of google.台湾/台灣 now punycode | offline TEST_WHOIS_PYTHON diff | expected change |
| T21 | S7.1, S7.2 | new ZZ == old effective ZZ minus the 15 mangled keys (closures compared by content); no dangling extend | `tmp/zz/zz_compare.py` (not committed) | pass |
| T22 | S7.1 | no duplicate assignments left | `tmp/zz/zz_dups.py` | pass |
| T23 | S7.3 | real whois.nixiregistry.in answer for google.in parses (name, registrar, expiry, ns) | offline TEST_WHOIS_PYTHON with captured answer | pass, manual |
| T24 | S7 | whois testdata regression vs master | offline diff | identical |
| T25 | S8.2-S8.4 | docker image built, smoke tested, pushed on tag | release workflow job `publish-docker-image`; check Docker Hub tags | pass (2.20261218.1 and 2.20261218.2, amd64 + arm64) |
| T26 | S8.3, S8.7 | local docker build behind proxy with `cacert` secret; `-V` = version; company CA absent in image | manual, 2.20260806.3 from PyPI | pass |
| T27 | S9.1 | `-d google.com -j` gives valid json with name, registrar, dates | docker image built from master + fix, behind proxy (whois fallback) | pass, manual |
| T28 | S10.1, S10.2 | investigateTld on the existing db: the 15 mangled-key suggestions and the broken `"extend": in"` lines are gone | `make test` / compare `tmp/analyzer/before.out` with `after.out` | pass |
| T29 | S10.3 | prepData round trip (quote in text, NULL, json list), delete with parameter, `_fromDb` on old values | `tmp/analyzer/check_db.py` | pass |
| T30 | S10.3 | same analyzer output from an old-format db and a converted new-format db | `tmp/analyzer/check_db.py` + investigateTld on both | identical |
| T31 | S10.5, S10.6 | HTML crawler (first version) on com, web, arpa, abarth, 2 Indian IDNs; 404 raises; NXDOMAIN without retry | `tmp/analyzer/check_crawler_live.py` | pass (superseded by T34) |
| T32 | S10.4, S10.7 | full rebuild of the db from IANA + PSL, then investigateTld | analizeIanaTld.py in scratch dir (`tmp/analyzer/fresh-db.*`) | pass: 1435 TLD, 6953 PSL, no quoted values, level 1-4 |
| T34 | S10.4 | json export == scraped HTML db: whois, manager, type, unicode name equal for all 1435; rdap differs only by trailing `/` (141) | compare script, session 2026-12-18 | pass |
| T35 | S10.4 | full rebuild from json, then investigateTld: same findings as the HTML-scraped db | `tmp/analyzer/json-db.*` vs `fresh-db.*` | pass: same findings; ~2 min instead of ~15; rtl names without bidi marks; txt cross-check silent |
| T33 | S10.8 | `ruff check` / `ruff format --check` / `mypy` on analizer/*.py | local venv | pass |
| T36 | S2.6 | `make check`, `make format`, `make mypy` pass with pinned versions; python pick with 3.9/3.10/3.11/3.12 listed gives 3.11 | local | pass |
| T37 | S9.2 | `-V` == `--Version` == getVersion(); `-S` == `--SupportedTld`, contains com | CI `tests/ci_cli.py`; fails on the old code | pass local |
| T38 | S8.8 | tag check passes for 2.20261218.1, fails for 2.20261218.2; local build gives the expected wheel/sdist names | local, same shell as the workflow step | pass; real run on next tag |
| T39 | S9.3 | fake whois (valid answer, exit 2): WhoisCommandFailed without -I, parsed with -I and --IgnoreReturncode | CI `tests/ci_cli.py`, offline; fails on the old code | pass local |
| T40 | S8.9 | `PKG_VERSION` = 2.20261218.1, Makefile.docker uses it; file written by build.sh passes `ruff format --check`; `bash -n` | local | pass |
| T41 | S11.1 | google.com answer renamed to hidden-valley.com, ns1.hidden.net, registrant "hidden" | CI `tests/ci_parse.py` (offline) | pass; master fails |
| T42 | S11.2 | str_to_date with +03:00, Z, none, +0000 under TZ=UTC / America/New_York / Asia/Tokyo | CI `tests/ci_parse.py` | pass; master fails in NY/Tokyo |
| T43 | S11.3 | -hevil.com, evil-.com, a..com, x.com/path, http://x.com, "a b.com", "", "." rejected; normal, xn--, co.uk, _dmarc accepted | CI `tests/ci_parse.py` | pass; master accepts all |
| T44 | S11.1-S11.3 | offline whois parse of all testdata domains, master vs branch, TZ=UTC and America/New_York | local diff | UTC identical; NY: master off by 4-5 h on 8 domains, branch = UTC |
| T45 | S11.3 | all ZZ keys and `_test` domains, testdata/DOMAINS.txt pass the validation | local script | 0 rejected |
| T46 | S8.10 | local `docker build` (cacert secret): VERSION=2.20261218.1 builds, `-V` = 2.20261218.1; VERSION=9.9.9 fails after 6 tries, no sleep after the last | local | pass; real run on next tag |
| T47 | S12.1 | clean venv, `pip install .` only: whodap >= 0.2.0 installed, all offline CI tests pass; `.[redis]` installs redis | CI `tests/ci_package.py` + local venv | pass local |
| T48 | S12.2 | `from whoisdomain import *` and every `__all__` name exists, without redis | CI `tests/ci_package.py` | pass; master fails (RedisCache) |
| T49 | S12.3 | no ZZ server with surrounding whitespace, no `domain_name` None | CI `tests/ci_package.py` | pass; master fails (iq, cf) |
| T50 | S12.3 | synthetic Freenom-style .cf answer parses: name, name servers | CI `tests/ci_package.py` (offline) | pass; master returns None |
| T51 | S13.1 | ` UTC`/` GMT` suffix, 7 fraction digits, .ml fallback parse; unknown text still raises in str_to_date; google.com with a bad creation date -> result, creation None, expiration kept; strictDates raises | CI `tests/ci_lookup.py` | pass; master raises |
| T52 | S13.2 | quota answer not cached; cached quota answer ignored; dbm fresh/expired/old-format; redis put `ex` (when redis installed) | CI `tests/ci_lookup.py` | pass; master caches quota |
| T53 | S13.3 | fake whois logs args: dns.lu then google.com with one pc -> google.com without `-h whois.dns.lu`, pc unchanged | CI `tests/ci_lookup.py` | pass; master leaks the server |
| T54 | S13.4 | fake whois prints answer then hangs; timeout 1 s + parse_partial_response -> parsed; without -> WhoisCommandTimeoutError | CI `tests/ci_lookup.py` | pass; master WhoisCommandFailedError |
| T55 | S13 | offline whois parse of all testdata domains, master vs branch | local diff | identical |
| T56 | S8.11 | run "Docker Hub description" by hand: job green, Docker Hub overview = README.md, links absolute, short description set | Actions -> Run workflow (user) | pass 2026-12-18: run 50387192526 green; Docker Hub short description set, overview 9352 bytes, GitHub links absolute |
| T57 | S8.11 | `actionlint` on both workflows; README size check | local | pass |
| T58 | S8.12 | release notes awk: 2.20261218.1 gives its 36-line section; unknown version -> fallback | local, same command | pass |
| T59 | S8.13 | `docker build` with the pinned base (cacert secret), VERSION=2.20261218.1: `-V` ok, Python 3.14.11, whodap 0.2.1 | local | pass |
| T60 | S8.14, S8.15 | build sdist + wheel: file lists identical to before (excludes removed); `twine check --strict` pass; wheel checks; classifiers in METADATA | local + CI job `package` | pass local |
| T61 | S8.12-S8.16 | `actionlint` on all workflows | local | pass |
| T62 | S8.12 | next release: GitHub release created after PyPI, notes = README section | real tag | pass 2.20261218.2 (attempt 2): notes = section + link; link rendered inside last bullet -> blank line added |
| T63 | S7.4 | ZZ servers for bh / البحرين / jo, not private; helsinki / juniper / xihuan -> UnknownTldError; real register.bh answer (testdata) parses: name, registrar, expiry, name servers | CI `tests/ci_package.py` | pass; master fails 7 |
| T64 | S7.4 | live .jo lookup (whois.nic.net.jo) parses | manual, from a host where port 43 to 193.188.64.228 works | open |
| T65 | S8.17 | offline CI tests in python:3.15.2-alpine3.25 (image of dependabot #100), package installed with pip | local docker | pass |
| T66 | S8.17 | CI matrix 3.15 green, live lookup on 3.15 | CI on the PR | pass (#103: 3.15 job green, live lookup ok) |
| T67 | S14.1-S14.5 | tests/ci_fixes.py: export, cache prune/atomic/default key, rdap mapping, last whois per thread, ProcFunc restart + caller pc + error | CI | pass; master fails every section (except the restart: Linux gives ECONNRESET there) |
| T68 | S14 | offline whois parse of all testdata domains, master vs branch | local diff | identical |
| T69 | S14.3 | live rdap google.com / google.nl: name, tld, naive dates, ns lower case; registrant = master (all fields redacted) | local, useTruststore | pass |
| T70 | S15.1 | bin/test.sh: stale outputs -> 49 of 56 fail, exit 1; after --update 0 failed, exit 0; broken registrar regex -> 12 fail, exit 1 | local | pass |
| T71 | S15.1-S15.2 | outputs identical on repeat and under TZ=America/New_York; fresh venv `pip install .` 0 failed; ~17 s | local | pass |
| T72 | S15.2 | CI step "Parser regression (testdata)" green on 3.11-3.15 | CI on the PR | first run: www.turkiye.gov.tr failed (absolute path in output) -> path replaced by <testdata>; rerun pass (#107) |
| T73 | S16.1 | synthetic answer: empty Name Server / Domain Status skipped, registrar on indented next line kept | CI `tests/ci_parse.py` | pass; master fails 2 |
| T74 | S16.1 | parser regression: only amnic.net changes (statuses, name servers); first try with [ \t]* only broke .nl registrar (google.nl, xs4all.nl) | bin/test.sh | pass |
| T75 | S17.2 | tests/ci_cli.py: -h / --help exit 0, unknown option exit 2, no option exit 1 | CI | pass; master fails |
| T76 | S17.3 | all relative links in README.md and docs/*.md resolve | local | pass |
| T77 | S17.3 | Usage.md examples (ParameterContext, kwargs, validTlds, exception classes) run offline | local | pass |
| T78 | S17.5 | the 8 released 2.x sections in docs/Updates.md are identical to README.md; relative links resolve | local | pass |
| T79 | S18.1-S18.3 | ci_fixes.checkRdapRedacted: placeholders dropped, next registrant field used, withRedacted keeps them, _rdap_ raw | CI | pass; master fails 3 + TypeError |
| T80 | S18.1 | live rdap google.com / cloudflare.net: registrant '' (withRedacted=True: placeholder); parser regression 0 failed | local | pass |
| T81 | S19.1 | ci_fixes.checkWhoisNotFound: no whois on PATH, and a missing custom cmd with stdbuf present -> "whois command not found" | CI | pass; master fails 2 |
| T82 | S8.18 | bug_report.md front matter parses (yaml); options named in it (-d, -p, --whoisOnly, -V) exist in main.py | local | pass |
| T83 | S17.6 | removed README sections (2.20260709.1 - 2.20260806.3) identical in docs/Updates.md; release-notes awk for 2.20261218.2 = 26 lines before and after; relative links resolve | local | pass |
| T84 | S20.1 | no `is True` / `is False` left in code; ruff, format, mypy --strict; offline CI tests + ci_cli; parser regression 56 domains 0 failed | local | pass |
| T85 | S10.9 | fresh venv (Python 3.14, CI install line): ruff check, format --check, mypy --strict on analizer/ clean; actionlint | local + CI | pass local |
| T86 | S3.2 | ci_fixes.checkRdapClientThreads: 16 threads at once (fake slow new_client): created once, same client for all, reused, own client per trust mode (truststore passes httpx client); first creation fails -> 1 error, next caller retries, 15 share it | CI | pass; without the lock 6 fail |
| T87 | S3.5 | ci_package.checkLazyWhodap: fresh `import whoisdomain` has no whodap / httpx2 in sys.modules; _makeClient uses whodap (fake new_client); mypy --strict; offline CI tests; live rdap google.com (truststore) | CI + local | pass; master fails 1 |
| T88 | S21.1 | ci_package.checkLazyImports: fresh import has no tld in sys.modules, TLD_LIB_PRESENT True; ci_lookup.checkPublicSuffix: www.google.com.tr offline -> public_suffix com.tr (same as master), none without the flag; ci_cli; parser regression 56/0 | CI + local | pass; master fails 1 |
| T89 | S22.1-S22.3 | tests/ci_rdap_429.py (real whodap + our httpx client over MockTransport, fake clock): Retry-After parsing; cooldown 120 / 60 / capped 3600 s, no request during it, cleared on success; rdapOnly retries 1 s + 2 s, Retry-After 3 s, > 10 s no retry, short cooldown waited; query() whois fallback without a 2nd rdap request; hook in both trust modes | CI | pass; hook removed: 6 fail, cooldown skip removed: 5 fail |
| T90 | S22.3 | live rdapOnly + truststore: google.com, cloudflare.net registrar | local | pass |
| T91 | S23.1-S23.2 | tests/ci_tlddb.checkReserved: list of _reserved, RFC per entry, 6 names raise WhoisReservedDomainError without rdap call, message, simplistic _exception, 1.in-addr.arpa keeps arpa entry, example.com/.net/.org still looked up | CI | pass; q2 check removed: 2 fail + crash |
| T92 | S24.1-S24.2 | tests/ci_tlddb.checkRdapOnly: entries private, default query uses rdap answer, whoisOnly WhoisPrivateRegistryError; gi/sc/win servers; port 43 live answers saved as testdata; parser regression 59/0 | CI + local | pass |
| T93 | S10.10-S10.11 | analyzer `make IanaDb.sqlite` + `make test` behind the proxy; special-use report empty, self-check (entry removed / RFC changed / extra) reported; ruff, format, mypy --strict analizer/ without requests stubs | local | pass |
| T94 | S24.3, S10.12 | ci_tlddb.checkDeadWhois: 9 keys private, cmc.iq whoisOnly WhoisPrivateRegistryError, mw/sx kept; DNS on 1.1.1.1 / 8.8.8.8 / 9.9.9.9 (also the 81 of S24.1: all NXDOMAIN), port 43 to the mw / sx IPs answers; analyzer report: only fj / gq (expected); regression 60/0 | CI + local | pass |
| T95 | S25.2-S25.3 | tests/ci_cli.checkArgparse: -D on a temp dir (2 .txt + 1 .lst) -> 3 domains; -f repeated + dup; -d repeated + dup; -a with -f -> file only; -t -r '^(sx|win)$' -> nic.sx, nic.win; offline (TEST_WHOIS_PYTHON); fails on master (-D rc 1) | CI + local | pass |
| T96 | S25.4-S25.5 | ci_cli: missing -f / -D path exit 101; --rdapOnly + --whoisOnly exit 2 with "not allowed with"; bare word exit 2; -h / --help 0, unknown option 2, no option 1 (kept) | CI + local | pass |
| T97 | S25.1 | ci_cli: --Vers prints the version; -V / --Version, -S / --SupportedTld, -I kept | CI + local | pass |
| T98 | S25.1, S25.4 | master vs branch: -T, -S, -V, --Vers, --Supp identical; -R -d com -d nl identical except object addresses; -d google.com -d nic.sx offline identical; bin/test.sh 60/0 | local | pass |
| T99 | S26.1 | tests/ci_cli.checkRuleset: -R -d com shows `_test google.com` and the domain_name regex, no `<function`; -R -d at shows `_split split on \n\n` and a findFirst rule; fails on master | CI + local | pass |
| T100 | S26.2 | ci_cli.checkArgparse: -f d.lst -> google.nl looked up (master: 0 domains); -f on a directory exit 101; -D still skips c.lst | CI + local | pass |
| T101 | S26 | ruff 0.17.8 check + format, mypy --strict whoisdomain/; ci_parse, ci_fixes, ci_tlddb, ci_idn, ci_package; bin/test.sh 60/0 | local | pass |
| T102 | S27.1 | ci_cli.checkRuleset: -R -d COM == -R -d com; google.com, www.bbc.co.uk, nic.рф = header + rules of com / co.uk / xn--p1ai; fails on master (COM empty) | CI + local | pass |
| T103 | S27.2 | ci_cli: -R -d foo.unknowntld -> exit 1, stdout empty, message on stderr; -R -d com -d unknowntld -> com rules, exit 1 | CI + local | pass |
| T104 | S27.3 | ci_cli: filterTldToSupportedPattern(["com"]) == "com", (["nope"]) is None; ruff 0.17.8, mypy --strict, ci tests, bin/test.sh 60/0 | CI + local | pass |
| T105 | S28.5 | analizer/serverDiff.py on master ZZ: 148 differ, A=91 B=10 C=47 D=0 E=0; after the change: 5 differ, all C | local | pass |
| T106 | S28.1, S28.3 | serverDiff.py --live (port 43, 5 s per backend): 47 C tlds; ZZ answer "tld not supported" / "does not exist" / timeout for 40, IANA answers with the nic.<tld> record; gf / mq old JWhoisServer data; 5 unclear | local | pass |
| T107 | S28.1, S28.4 | saved IANA answers parsed offline (TEST_WHOIS_PYTHON) for the 42: name, registrar, creation, expiration, name servers all set; testdata nic.fun, nic.audio, nic.gf, nic.creditunion; bin/test.sh 64/0 | CI + local | pass |
| T108 | S28.1, S28.4 | tests/ci_tlddb.checkMovedServers: 42 tlds have IANA's server; gf / mq extend fr | CI | pass |
| T109 | S29.1 | live port 43 (2 s delay): whois.donuts.co nic.<tld> for 236 tlds + whois.identitydigital.services for academy / email / agency: all 239 "TLD is not supported."; gi on identitydigital still answers | local | pass |
| T110 | S29.1, S29.2 | tests/ci_tlddb.checkDonutsRdapOnly: 236 marked lines, all private, no tld with whois.donuts.co, nic.academy whoisOnly WhoisPrivateRegistryError, default query rdap answer (fake), charity / foundation / gives kept; master ZZ: 3 fail | CI + local | pass |
| T111 | S29 | ruff 0.17.8 check + format, mypy --strict; ci_cli, ci_fixes, ci_idn, ci_lookup, ci_package, ci_parse, ci_rdap_registrar, ci_tlddb; bin/test.sh 64/0; serverDiff still 5 differ (S28.3) | local | pass |
| T112 | S30.1-S30.2 | live port 43 (3 s per backend): 134 tlds; 11 "TLD is not supported", 114 connect errors, 9 answers; retry IPv4 only: 114 timeout / refused (3 backends); gmo / nic.br 80 / 443 open; rdap (truststore) answers nic.amazon / desi / globo / juegos / apple / versicherung | local | pass |
| T113 | S30.2-S30.4 | tests/ci_tlddb.checkRdapOnlyRest: 127 private, 7 alias keys private, nic.amazon whoisOnly WhoisPrivateRegistryError, 7 kept servers; master ZZ: 3 fail | CI + local | pass |
| T114 | S30.4 | testdata nic.cd / sl / za / kred / health: name, registrar, dates, name servers parsed; bin/test.sh 69/0 (other outputs unchanged); ruff, mypy, all ci tests; serverDiff 5 differ | CI + local | pass |
| T115 | S31.1-S31.2 | tests/ci_tlddb.checkUnicodeAliasKeys: ZZ keys all ascii; TldInfo with "äzz" + its punycode in both orders -> punycode entry wins, user dict with "äzz" overrides | CI + local | pass |
| T116 | S31.3 | effective tld table master vs branch (flattened, 1526 punycode keys): only xn--80asehdb `_server` and 9 `_test` differ; ci_tlddb idn tld servers / `_test` checks | CI + local | pass |
| T117 | S31.3 | live port 43 answers parsed offline (TEST_WHOIS_PYTHON): nic.онлайн, google.台灣, google.台湾, nic.网址, nic.新闻, nic.联通 -> name, registrar, creation, expiration set; IANA whois for the 10 changed / checked tlds | local | pass |
| T118 | S31 | ruff 0.17.8 check + format, mypy --strict; ci_tlddb, ci_idn, ci_package, ci_lookup, ci_fixes, ci_rdap_registrar, ci_rdap_429, ci_cli, ci_parse; bin/test.sh 69/0 | local | pass |
| T119 | S32.1-S32.3 | tests/ci_lookup.checkRefusedReset (fake whois: header + error on stderr, exit 2): refused / reset without answer -> WhoisCommandFailedError naming the reason, simplistic `_exception`; unreachable (IPv6) + refused -> WhoisCommandFailedError; reset after google.com answer -> parsed; No route to host -> WhoisCommandFailedError; on master 6 fail (FailedParsingWhoisOutputError) | CI + local | pass |
| T120 | S32 | ruff 0.17.8 check + format, mypy --strict; all ci tests; bin/test.sh 69/0 | local | pass |
| T121 | S32.1 | `make test` (live): hm / sy (port 43 refused) and hk (hkirc rate limit: reset) show WhoisCommandFailed, not FailedParsingWhoisOutput | live (user) | pass (2026-12-21) |
| T122 | S33.1 | tests/ci_tlddb.checkHkIdnTest: 香港 _test is the new domain, hk keeps hkirc.hk, testdata input + output present | CI + local | pass |
| T123 | S33.1-S33.2 | testdata xn--blq35eru2b4ynehd87sxlz.xn--j6w193g (live answer 2026-12-21): name 香港互聯網註冊.hk (was the whole line incl. "Bundled Domain Name"), registrar, registrant, dates, name servers; bin/test.sh 70/0, other outputs unchanged; ruff, mypy, ci tests | CI + local | pass |
| T124 | S34.1 | tests/ci_lookup.checkCache: hkirc rate-limit answer -> WhoisQuotaExceededError, cache empty; without the new string: FailedParsingWhoisOutputError + cached (2 fail) | CI + local | pass |
| T125 | S34.2 | testdata/hkirc.hk real answer (live 2026-12-21): name hkirc.hk, registrar, registrant, dates, 4 name servers; bin/test.sh 70/0; ruff, mypy, ci tests | CI + local | pass |
| T126 | S35.1-S35.2 | bin/test.sh / ci_parse: hkirc.hk and 香港互聯網註冊.香港 dnssec True (was False); the other 68 outputs unchanged (sgnic.sg / register.bg stay False); ruff, mypy, ci tests | CI + local | pass |
| T127 | S36.1 | bin/test.sh: testdata/sgnic.sg = live answer 2026-12-21; output has name, registrar, registrant, dates, 3 name servers, dnssec True; other outputs unchanged except register.bg | CI + local | pass |
| T128 | S36.2 | ci_parse.checkDnsSecWording: sg signedDelegation True / unsigned False, bg active True / inactive False; register.bg output dnssec True | CI + local | pass |
| T129 | S37.1 | bin/test.sh: testdata/nic.kz (live answer 2026-12-21): registrar KAZNIC, registrant KazNIC, 3 name servers, creation / updated / expiration dates | CI + local | pass |
| T130 | S38.1, S38.3 | bin/test.sh: testdata/xn--8pry35awnc453b.xn--yfro4i67o (live answer of whois.zh.sgnic.sg 2026-12-21): registrar CSC, registrant SPH MEDIA LIMITED, 4 name servers, dnssec False, 3 dates | CI + local | pass |
| T131 | S38.2, S38.3 | live port 43, 2026-12-21: whois.ta.sgnic.sg answers for xn--rlcus7b3d.xn--clchc0ea0b2g2a9gcd; offline parse of that answer gives name, registrar, 2 name servers, 3 dates | manual | pass |
| T132 | S39.1-S39.3 | tests/ci_lookup.checkRefusedReset: fake whois "connect: Network is unreachable" exit 2 -> WhoisCommandFailedError "did not answer (Network is unreachable)", simplistic `_exception`; unreachable + refused names refused; No route to host unchanged | CI + local | pass |
| T133 | S40.1-S40.3 | bin/test.sh: testdata/nic.xn--zfr164b (live answer of whois.nic.xn--zfr164b 2026-12-21): registrar, status, 5 name servers, dnssec False, 3 dates; live port 43 2026-12-21: nic.xn--55qw42g same layout on whois.nic.xn--55qw42g, whois.conac.cn data stale | CI + local | pass |
| T134 | S41.1-S41.3 | bin/liveTestCheck.py --tld '^(com|nl|kz|sg)$' with a fake whois (garbage, short answers, refused): NONE / ERR_FailedParsingWhoisOutputError flagged, refused listed not flagged, exit 1; DOMAINS.txt domains included (nic.kz, meta.co.uk) | manual | pass |
| T135 | S41.1-S41.5 | live run with bin/whois43.py (no whois cli on this host), 2026-12-21: report.tsv + raw answers; 540 domains / 507 servers: ok 503, failed 15, timeout 10 (listed, not flagged), 12 flagged (Plan.md); jp needs `/e` (added to whois43.py, like the whois cli): ac.jp / ad.jp ok after | manual (live) | pass |
| T136 | S41.1, S41.5 | whois cli 5.6.6 installed (2026-12-21): `whois --verbose icu.ac.jp` sends `icu.ac.jp/e` (whois43.py does the same); liveTestCheck with the cli on the 12 flagged tlds: same 6 flagged (spb.ru, ac.uk, com.ru, tw, vg, xn--ygbi2ammx), jp / bg / dz / sa IDN ok | manual (live) | pass |
| T137 | S42.1 | bin/test.sh: testdata/imperial.ac.uk (live answer of whois.nic.ac.uk 2026-12-21): name, registrar Jisc, registrant Imperial College, country GB, 4 name servers, dnssec True, creation + expiration (no updated in the answer); liveTestCheck --tld '^ac\.uk$' ok | CI + local | pass |
| T138 | S43.1-S43.3, S43.4-S43.6 | tests/ci_tlddb.checkTestDomains: servers, `_test`, `extend` of the IDN tlds, gov.uk whoisOnly WhoisPrivateRegistryError | CI + local | pass |
| T139 | S43.1-S43.2, S43.4-S43.6 | bin/test.sh 80/0: live answers 2026-12-22 google.tw, google.com.ru, iac.spb.ru, имена.бг, nic.dz, google.sa, سجل.السعودية; register.bg name + 6 name servers | CI + local | pass |
| T140 | S43 | bin/liveTestCheck.py on vg tw com.ru spb.ru bg бг dz الجزائر sa السعودية: all ok; فلسطين refused (listed) | manual (live) | pass (2026-12-22) |
| T141 | S44.1-S44.2 | tests/ci_parse.checkRegistrarIanaId (292, Sponsoring 9999, not applicable / empty / absent -> ""); bin/test.sh 80/0: 16 outputs changed, only this field, each equal to the number in its input | CI + local | pass |
| T142 | S45.1 | ci_parse.checkFlexiregRedacted: google.com.ru registrant "" and country US; bin/test.sh 81/0 (google.com.ru, iac.spb.ru registrant "" now) | CI + local | pass |
| T143 | S45.2, S45.5 | ci_tlddb.checkTestDomains: the 6 Flexireg zones, own `_test` domains; liveTestCheck on the zones, mw, th, հայ and the 12 India IDN tlds: ok (سورية whois refused) | CI + manual (live) | pass (2026-12-22) |
| T144 | S45.3 | ci_rdap_429.checkExtraServers: td asked at rdap.nic.td, IANA's entry wins, other unlisted tld not asked; live rdapOnly google.td, google.sd, tld.sy, سورية | CI + manual (live) | pass (2026-12-22) |
| T145 | S45.4 | bin/test.sh: testdata/google.mw: registrant Google LLC, creation 2002, updated 2022, expiration 2027-10-05 | CI + local | pass |
| T146 | S46.1-S46.3 | scan of 230 tlds + rdap / whois comparison of 24; after the change live rdapOnly for the added tlds: a real domain has data, an unregistered name gives None | manual (live) | pass (2026-12-22), except ve: data in the comparison, TLS errors later |
| T147 | S46.2 | ci_rdap_429.checkExtraServers: ve server with a path; all extra servers https with a final slash | CI + local | pass |
| T148 | S47.1-S47.3 | ci_rdap_429.checkRegistrarFollowUp: registrar good / 429 / 500 / 400 / 404 / html / JSON without domain / list / timeout -> registrar answer or registry answer, no cooldown; before the fix 6 of 9 fail | CI + local | pass |
| T149 | S48.1 | live nic.web: rdap and whois give registrar, dates, name servers; unregistered name gives None (rdap) | manual (live) | pass (2026-12-22) |
| T150 | S8.9, S8.12, S17.5, S17.6 | release 2.20261222.1 before the tag: sdist + wheel build, twine check --strict, wheel in a clean venv: `-V`, google.com; README section = Updates.md section, README keeps 2 releases | local | pass |
| T151 | S8.1-S8.4, S8.11, S8.12 | release 2.20261222.1: workflow ok at attempt 1; PyPI wheel + sdist = GitHub assets (sha256); notes = README section; Docker :2.20261222.1 = :latest, amd64 + arm64; clean PyPI install: `-V`, google.com, google.ch, nic.web | manual (live) | pass (2026-12-22) |

## Not covered yet
- T9-T13 are manual; could become CI with mocked HTTP (no network).
