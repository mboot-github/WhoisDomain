# Conversation 2026-12-21

## S30 merged (continued from 2026-12-20)
- #134 merged (CI green), then #135 = second merge of the same branch, empty diff; master = a6277de, CI green.

## Crosscheck + handover (branch docs-after-135)
- S30 vs code: tlds without IANA whois that keep a ZZ server = cd et health kred sl uk za (S30.4); ci_tlddb all ok;
  619 private entries; 72 testdata dirs; serverDiff 5 differ (S28.3).
- Plan: S30 ticked; open: unicode alias override (root fix), S28.3 kept 5, nic.mw parser gap, T9-T13, client class.
- Handover.md rewritten. Scratchpad cleaned (venv, live answers, scripts).

## S31 unicode alias keys (branch unicode-alias-keys)
- User asked plan: fix unicode alias keys overriding punycode entries; plan approved ("Start the plan").
- Found: all 118 unicode ZZ keys have a punycode key; flattened, 12 pairs differ. Old note "新闻 / 联通 wrong server"
  was wrong (only `_test` None); онлайн really had no server; 台湾 / 台灣 server only in the unicode entry.
- IANA whois checked for 10; live port 43: whois.nic.xn--80asehdb ok, twnic ok, whois.nic.xn--ses554g timeout
  (DNS fine on 1.1.1.1 / 9.9.9.9) -> keep knet.
- Done: 118 unicode keys dropped, 7 punycode entries took the data that won before; _initOne punycode rule;
  ci_tlddb.checkUnicodeAliasKeys; عراق dropped from checkDeadWhois. Effective table master vs branch: only
  xn--80asehdb server + 9 `_test`. Live answers parsed offline (no whois cli on host; rdap needs truststore).
- ruff, mypy, all ci tests ok. Docs: Spec S31, Plan, Tests T115-T118, README.

## S31 merged; crosscheck + handover (branch docs-after-137)
- #137 merged (fdc67ab = branch tree), master CI green.
- Crosscheck: ZZ 1531 keys, 0 non-ascii, 606 private; nic.онлайн -> xn--80asehdb; _initOne rule as S31.2;
  ci tests all ok, bin/test.sh 69/0, ruff, mypy ok; serverDiff 5 differ (S28.3 4 open + xn--ses554g by choice).
  README "next release" line ok; analizer/oneTld.py comment already says alias keys not needed.
- Root vtmp/ was gone: scratch venv used. CI rule: 8 releases, 7 artifacts, none older than 14 days -> no cleanup.
- Plan + Handover updated.

## make test: hm / sy / hk FailedParsingWhoisOutput (branch whois-refused-reset)
- #138 docs merged. User ran make test: hkirc.hk, registry.hm, tld.sy -> FailedParsingWhoisOutput, empty answer.
- Live: hkirc answers 1-2 quick queries, then "Connection reset by peer" (rate limit; hk + xn--j6w193g both test
  hkirc.hk). whois.registry.hm 43 refused, 80/443 timeout; whois.tld.sy 43 refused, 80/443 open (testdata 2026-12-19
  ok). IANA lists both servers, no rdap.
- User asked why refused is not "connection refused" like timeouts: whoisCliInterface._postProcessingResult cut
  "connect: Connection refused" / "fgets: Connection reset by peer" out of the cli output and returned the header
  as the answer (since 2023) -> parser: FailedParsingWhoisOutput. User: fix on a new branch.
- Fix (S32): no answer beyond the cli header -> WhoisCommandFailedError "whois server did not answer (<reason>)";
  answer before the reset still parsed. ci_lookup.checkRefusedReset (6 fail on master). ruff, mypy, ci tests, 69/0.

## S32 merged; crosscheck + handover (branch docs-after-139)
- #139 merged (8f7d501 = branch tree). Crosscheck: S32 = code; ruff, mypy, ci tests, bin/test.sh 69/0.
  docs/Usage.md: WhoisCommandFailedError line names refused / reset. T121 (live make test on master) still open.
- Plan + Handover updated.

## 香港 own test domain (branch hk-idn-test-domain)
- #140 docs merged. User: give 香港 its own test domain.
- Live (hkirc rate limit: resets even 15 s apart): hkirc.香港 / nic.香港 reset; 政府.香港 "not available";
  香港互聯網註冊.香港 (xn--blq35eru2b4ynehd87sxlz.xn--j6w193g) full record (bundled with hkirc.hk) -> _test + testdata.
- Its parse showed hk name = whole line incl. "Bundled Domain Name: HKIRC.HK": domain_name regex -> first word.
- Found: testdata/hkirc.hk is a rate-limit answer (expected FailedParsingWhoisOutput); hk dnssec not parsed;
  6 more groups of tlds share one _test. In Plan, not done (scope).
- ci_tlddb.checkHkIdnTest; bin/test.sh 70/0; ruff, mypy, ci tests ok. Spec S33, Tests T122-T123, README.

## S33 merged; crosscheck + handover (branch docs-after-141)
- First "merged": #141 still open, BLOCKED (checks green) -> told user. Then merged (e5ac6a2 = branch tree).
- Crosscheck: S33 = code (_test, hk domain_name rule, testdata); ruff, mypy, ci tests, bin/test.sh 70/0.
- Plan + Handover updated.

## hkirc rate limit in QuotaStrings (branch hkirc-quota)
- #142 docs merged. User: add the hkirc rate-limit text to QuotaStrings.
- Added "time before starting another enquiry" (only in that answer in testdata). ci_lookup.checkCache: hkirc text
  -> WhoisQuotaExceededError, not cached (2 fail without it). testdata/hkirc.hk: real answer (live, after a 70 s
  wait) replaces the rate-limit text; parses fully. bin/test.sh 70/0; ruff, mypy, ci tests ok. Spec S34, T124-T125.

## S34 merged; crosscheck + handover (branch docs-after-143)
- #143 merged (d135ee1 = branch tree). Crosscheck: S34 = code; ruff, mypy, ci tests, bin/test.sh 70/0.
- Plan + Handover updated.

## hk dnssec (branch hk-dnssec)
- #144 docs merged. User: fix the hk dnssec parsing.
- hk prints "DNSSEC:" with the value on the next line ("signedDelegation"; 香港 bundled: "signedDelegation /
  signedDelegation"); _doDnsSec read only the same line. Fix: empty value -> next non-empty line; "/" parts.
- bin/test.sh: only hkirc.hk + 香港互聯網註冊.香港 change (dnssec True); outputs updated; 70/0, ruff, mypy, ci ok.
- Seen, not changed: sgnic.sg (next line "signed") and register.bg ("active") stay False -> Plan.

## S35 merged; crosscheck + handover (branch docs-after-145)
- #145 merged (c2fb3ce = branch tree). Crosscheck: S35 = code; ruff, mypy, ci tests, bin/test.sh 70/0.
- Plan + Handover updated.

## sg / bg dnssec (branch sg-bg-dnssec)
- #146 docs merged (e14def2). User asked for the todo list; live check of S35 follow-up first.
- Live 2026-12-21: whois.sgnic.sg now answers in the ICANN layout (`DNSSEC: signedDelegation` / `unsigned`);
  parsing the live sgnic.sg answer gave None (testdata had the old layout, so bin/test.sh stayed green).
  whois.register.bg: `DNSSEC: active` (register.bg) / `inactive` (google.bg, abv.bg, bnb.bg).
- User: go ahead with the sg and bg fix; split Plan.md ("plan.mdd") into Plan (open) and Done.
- ZZ["sg"] extends com (+ Registrant Name); _doDnsSec accepts exact `active`. testdata/sgnic.sg = live answer.
  bin/test.sh: only sgnic.sg + register.bg change; 70/0. ci_parse.checkDnsSecWording. ruff, mypy, ci tests ok.
  Spec S36, T127-T128. Plan.md split: open items stay, done items moved to Done.md.
- Root vtmp/bin/python points to a missing python3.11: scratch venv used.

## S36 merged; crosscheck + handover (branch docs-after-147)
- #147 merged (3b7fa1c = branch tree). Crosscheck: S36 = code (ZZ["sg"] extends com, `active` in _doDnsSec);
  bin/test.sh 70/0; ZZ 1531 keys, 606 private; dnssec True in 15 outputs. Master CI for #147 was queued.
- Handover updated (next steps point to Plan.md groups).

## make test + kz (branch kz-layout)
- User ran `make test` on master (./typescript). T121 pass: hm / sy refused, hk reset -> WhoisCommandFailed "did not
  answer". Timeouts: gp, ir, pf, ws, jo; sx DNS failed once, ok in test3; td "Network is unreachable" (IPv6) gives
  WhoisCommandFailed without the "(reason)" text.
- Name / date scan: kz lost registrar + all dates (layout change: dot-padded keys, `Expiration date` added; no testdata).
  dz `N/A`, sa / lv / ae publish no dates (live check): nothing to fix.
- User: timeouts can be rate limiting per source IP; some servers say "try again" without a time limit, so no hard
  rate-limit rules; rdap would be nice where it behaves better. Do not mark tlds dead on a timeout alone.
- ZZ["kz"] rewritten for the padded keys; testdata/nic.kz = live answer; bin/test.sh 71/0; ruff, ci_parse, ci_tlddb ok.
  Spec S37, T129.

## S37 merged; crosscheck + handover (branch docs-after-149)
- Conflict on the log file after #148 merged: rebased kz-layout, both sections kept; force push by user.
- #149 merged (71ebf85 = branch tree). Crosscheck: S37 = code (ZZ["kz"] padded keys, xn--80ao21a extends kz);
  bin/test.sh 71/0; ruff, ci_parse / ci_tlddb / ci_lookup / ci_idn / ci_package / ci_rdap_registrar ok; ZZ 1531 keys,
  606 private. T121 pass (user's make test). Plan, Done, Tests, Handover updated.

## sg IDN tlds live check (branch sg-idn-servers)
- Live port 43 (socket): IANA whois for xn--yfro4i67o = whois.zh.sgnic.sg, for xn--clchc0ea0b2g2a9gcd = whois.ta.sgnic.sg.
  whois.sgnic.sg (ZZ server of xn--yfro4i67o) answers "Error code: 10110 ... must end with .sg": wrong server.
  ta.sgnic.sg (old `_test`) rejected by the ta server; nic.* / sgnic.* in the IDN tlds: "usage restrictions" (01044).
- Real domains found: 联合早报.新加坡 (SPH Media, CSC) and தமிழ்.சிங்கப்பூர். Both answers in the S36 sg layout,
  parsed fully with the current rules (offline, TEST_WHOIS_PYTHON).
- ZZ: xn--yfro4i67o -> whois.zh.sgnic.sg + `_test`, xn--clchc0ea0b2g2a9gcd `_test` fixed. testdata for the zh domain
  only (the ta registrant is a private person). bin/test.sh 72/0; ruff, mypy, ci_tlddb / ci_parse / ci_idn ok.
  Spec S38, T130-T131.

## S38 merged; crosscheck + handover (branch docs-after-151)
- #151 merged (2eeecd1 = branch tree), master CI green. Crosscheck: S38 = code (xn--yfro4i67o whois.zh.sgnic.sg +
  `_test`, xn--clchc0ea0b2g2a9gcd `_test`); bin/test.sh 72/0; ruff, mypy, ci_tlddb / ci_parse / ci_lookup / ci_idn /
  ci_package / ci_rdap_registrar ok; ZZ 1531 keys, 606 private. Spec S28.3 note, Plan item moved to Done, Handover.

## td: Network is unreachable (branch td-unreachable)
- #152 (docs-after-151) already merged. User: add the reason for "Network is unreachable" (td, make test 2026-12-21).
- WhoisCliInterface.CONNECTION_ERRORS += "connect: Network is unreachable" (last: refused / reset win when the cli
  prints several). ci_lookup.checkRefusedReset covers it + unreachable-then-refused names refused. README next
  release line. ci_lookup all ok, ruff, mypy, bin/test.sh 72/0. Spec S39, T132.

## S39 merged; crosscheck + handover (branch docs-after-153)
- #153 merged (06002c1 = branch tree), master CI green. Crosscheck: S39 = code (CONNECTION_ERRORS 3rd entry, order
  refused / reset / unreachable), README line; ci_lookup / ci_parse / ci_tlddb / ci_idn / ci_package /
  ci_rdap_registrar / ci_cli ok, ruff, mypy, bin/test.sh 72/0. Plan td item -> live check only; Done, Handover.

## .公益 / .政务 server (branch conac-idn-test)
- #154 (docs-after-153) already merged. CI cleanup check: 8 releases, 7 artifacts all 2026-12-18 -> nothing.
- User: start with xn--55qw42g / xn--zfr164b (Plan S28.3). IANA: whois.nic.<tld> (CNAME whois.ngtld.cn, CNNIC),
  ZZ had whois.conac.cn + `_test` conac.cn (not in the tld). No real domain found by DNS (中国.政务, 中国机构编制网.政务,
  ...); nic.<tld> exists on both servers. conac.cn data stale (updated 2024-10-15, expiry 2025-11-13), CNNIC current
  (updated 2026-11-13, expiry 2027-11-12) -> IANA server, `_test` nic.<tld>. testdata nic.xn--zfr164b, bin/test.sh 73/0;
  ruff, mypy, ci_tlddb / ci_parse / ci_idn / ci_lookup ok. README next release line. Spec S40, T133.

## S40 merged; crosscheck + handover (branch docs-after-155)
- #155 merged (001acb7 = branch tree), master CI green. Crosscheck: S40 = code (both ZZ entries whois.nic.<tld> +
  `_test` nic.<tld>, no conac left in ZZ); bin/test.sh 73/0; ruff, mypy, ci_tlddb / ci_parse / ci_idn / ci_lookup /
  ci_package / ci_rdap_registrar ok (ci_cli not run: needs whoisdomain on PATH, CI green); ZZ 1531 keys, 606 private.
  Plan: small follow-up registrar_iana_id (Sponsoring Registrar IANA ID). Done, Handover.

## Live check of the test domains (branch live-test-check)
- #156 (docs-after-155) merged. User: start the live check script (Plan: testdata hides registry changes).
- bin/liveTestCheck.py: own `_test` of every non-private tld (`_test: None` skipped) + testdata/DOMAINS.txt (kz has
  no own `_test`), whois only, per-server gap 15 s (hkirc 75 s), round robin; flags None / no name / no dates /
  exceptions; timeouts / refused / reset listed, not flagged. bin/whois43.py: port 43 stand-in (no whois cli here),
  `/e` for JPRS. Fake whois test: flagged + exit 1. Full run 540 domains: 503 ok, 12 flagged -> Plan (ac.uk new
  layout = parser, vg / tw / spb.ru / com.ru / فلسطين test domains, bg / dz / sa IDN extend com). Spec S41, T134-T135.
- PR #157 open, CI green. User installed the whois cli (5.6.6): it sends `/e` to JPRS like whois43.py; rerun of the
  12 flagged with the cli: same 6 real findings (T136). Handover gotcha "no whois cli on this host" is outdated.

## S41 merged; crosscheck + handover (branch docs-after-157)
- #157 merged (a46ca82) without the T136 commit (pushed after the merge): cherry-picked here. Master CI green.
  Crosscheck: S41 = code (gap 15 / hkirc 75, known date-less + bg / dz / sa IDN, not-flagged set, whoisOnly + force +
  strictDates, report.tsv, JPRS /e); liveTestCheck --tld sg|kz ok; bin/test.sh 73/0; ci_tlddb / ci_parse / ci_lookup ok.
  Done, Handover (whois cli now on this host).

## .ac.uk layout (branch ac-uk-layout)
- #158 (docs-after-157) merged. User: start with the ac.uk parser fix.
- whois.nic.ac.uk (CentralNic) answers in the ICANN layout; ZZ["ac.uk"] now extend com + server + _test (old rules
  removed). testdata imperial.ac.uk (whois cli, 2026-12-21); bin/test.sh 74/0; ci_tlddb / ci_parse / ci_lookup / ci_idn,
  ruff, mypy ok; liveTestCheck ac.uk ok. README line. Spec S42, T137.
- gov.uk (extends ac.uk): whois.gov.uk gone; whois.nic.uk only knows the gov.uk zone. User: second-level zones of
  some countries have their own whois servers (saved as memory) -> Plan: gov.uk, spb.ru / com.ru look for own server.

## S42 merged; crosscheck + handover (branch docs-after-159)
- #159 merged (ef1f72c = branch tree). Crosscheck: S42 = code (ac.uk extend com + server + _test, old rules gone,
  gov.uk unchanged); bin/test.sh 74/0; ci_tlddb / ci_parse / ci_lookup / ci_idn / ci_package / ci_rdap_registrar ok.
  Done, Handover.
