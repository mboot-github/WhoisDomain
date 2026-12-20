# Conversation 2026-12-20

## -R and -f cli bugs (branch cli-r-f-fix, S26)
- User: plan fix of -R and -f, explain first. Plan in sidebar; user: "Start the plan".
- Open question (-R IGNORECASE suffix) not answered: suffix only when the rule ignores case (strings like `_test` no suffix).
- -R: tld_regexpr values are closures from finders.py (R, findFromToAndLookFor, ...); ShowRuleset only knew
  re.compile reprs. finders.describe() stores `rule` / `ignoreCase` in the function `__dict__` (setattr: ruff B010,
  attribute assignment: mypy attr-defined). No hot-path change.
- -f: getTestFileOne returned early for names not ending in .txt; filter moved to getTestFilesAll (-D, now sorted).
  -f on a directory was already exit 101 (mustExist is_file); now tested.
- ruff: useless `return` at the end of getTestFileOne removed.
- New ci_cli checks fail on master main.py (function repr; -f d.lst 0 domains), pass on branch. ruff, mypy, ci tests,
  bin/test.sh 60/0 ok. Test venv in the scratchpad (no whoisdomain on PATH locally).
- #126 CI green (8 jobs), user merged; master = bc42b7f.

## Crosscheck + handover (branch docs-after-126)
- Spec S26 vs code: describe() in all 5 finders; 13560 callable rules, all with `rule`; .txt filter only in
  getTestFilesAll; T99-T101 in ci_cli. Plan: #126 ticked; new follow-up: -R with a domain or unknown tld prints nothing.
- Handover.md rewritten. Scratch venv removed.
- #127 merged, master = 9e93563.

## -R with a domain or unknown tld (branch cli-ruleset-domain, S27)
- Plan in sidebar; user: "Start the plan". Open questions not answered: defaults taken (header `# <arg> -> <tld>`
  when the name differs from the tld after lower/strip; unknown tld exit 1, not 101).
- rulesetKey(): key as given (lowered), else domainToAscii + filterTldToSupportedPattern. domainToAscii imported from
  whoisdomain.idnDomain (not exported by the package: mypy attr-defined).
- filterTldToSupportedPattern raised IndexError for one label: guarded (`len(dList) > 1`, ruff magic value with 2).
- docs/whoisdomain-cli.md help block regenerated with COLUMNS=100 (width the existing block matches).
- New checks fail on master (-R -d COM empty), pass on branch; ruff, mypy, all offline ci tests, bin/test.sh 60/0.
- #128 CI green (8 jobs), user merged; master = 7417144.

## Crosscheck + handover (branch docs-after-128)
- Spec S27 vs code: rulesetKey + exit code in main.py, guard in tldInfo.py, T102-T104 in ci_cli. All 1644 ZZ tld
  keys have a ruleset (no key found by filterTldToSupportedPattern without one). `-R -d localhost` shows the reserved
  entry (it is a key): fine.
- Plan: #128 ticked. Handover.md rewritten. Scratch venv removed.
- #129 merged, master = 80ecca9.

## ZZ servers vs IANA, live check (branch zz-server-diff, S28)
- User: plan the 46 server-name differences live check; "often following the cname chain helps". Plan in sidebar;
  user: "Start the plan". Open questions not answered: defaults taken (same backend -> IANA name; live from this host).
- Recount: 148 tlds differ by name (the 46 = differing IPs, list not saved). analizer/serverDiff.py: CNAME chain on
  system + 1.1.1.1 + 9.9.9.9 -> A=91 same backend, B=10 same IPs (knet / zdns), C=47, no dead names.
- No whois cli on this host: port 43 via socket; port 43 works behind the proxy.
- First live run used inherited `_test` google.com (extend com): useless; now the tld's own `_test`, else nic.<tld>.
- Live: uniregistry / tucows / afilias / donuts names answer "Tld not supported" (while giving a "Domain Name:" line),
  centralnic "does not exist", nic.bf timeout; IANA servers give the nic.<tld> record. gf / mq: mediaserv JWhoisServer
  with old data, IANA = AFNIC (fr format). 42 changed, 5 kept.
- Saved IANA answers parsed offline: all fields set. 4 added to testdata.
- A/B (101): `_server` set to the IANA name; serverDiff after: 5 differ (the kept C).
- investigateTld.py: xMain() only under __main__ (serverDiff imports makeResolvers).
- Found: ~240 rdap-only tlds keep whois.donuts.co etc. ("TLD is not supported"); unicode alias keys override punycode
  entries (онлайн, 新闻, 网址, 联通). Both in Plan, not changed.
- #130 CI green (8 jobs), user merged; master = 1e352a5.

## Crosscheck + handover (branch docs-after-130)
- S28 vs code: serverDiff on master: 5 differ, all C = the 5 kept of S28.3; ci_tlddb all ok (42 moved, gf / mq fr);
  testdata 4 added. Plan: #130 ticked; open: rdap-only donuts tlds, unicode alias override, 5 kept (recheck).
- Handover.md rewritten. Scratchpad cleaned (venv, live answers).

## rdap-only Donuts tlds (branch donuts-rdap-only)
- User: "can we plan: make the rdap-only donuts tlds private"; plan accepted unchanged ("Start the plan").
- Live port 43, 2 s delay: whois.donuts.co nic.<tld> for 236 tlds + whois.identitydigital.services for 3: all
  "TLD is not supported.". gi (same backend) still answers.
- 236 ZZ lines -> `{"_privateRegistry": True}` with comment; `_donuts` kept with comment. ci_tlddb.checkDonutsRdapOnly
  (fails 3 on master ZZ). All ci tests, bin/test.sh 64/0, ruff, mypy ok; serverDiff 5 differ (unchanged).
- Open: other ~120 rdap-only tlds with a ZZ server (later, same live check).
- #132 CI green (8 jobs), user merged; master = 4f69d9d.

## Crosscheck + handover (branch docs-after-132)
- S29 vs code: 236 marked lines, all private, no tld with whois.donuts.co; ci_tlddb all ok; serverDiff 5 differ.
  Plan: S29 ticked; open: other ~120 rdap-only tlds, unicode alias override, S28.3 kept 5.
- Handover.md rewritten. Scratchpad cleaned (venv, live answers).

## Other rdap-only tlds (branch rdap-only-rest)
- User: "can we plan: live check the other ~120 rdap-only tlds"; plan accepted unchanged.
- 134 tlds (IanaDb 2026-12-19: no whois, ZZ server, not private). Live port 43, 3 s per backend (~25 min, many
  15 s timeouts). "Network is unreachable" = IPv4 failed, then IPv6 (no route here); retry IPv4 only: timeout /
  refused on 3 backends (gmo 118.27.94.84, nic.br 200.160.2.70, 213.248.243.x for 64 whois.nic.<tld>);
  gmo / nic.br answer on 80 / 443. rdap needs useTruststore here (proxy CA); answers for amazon, desi (EBERO), ...
- 127 private + 7 unicode alias keys (alias overrides punycode); kept cd et sl za uk kred health, testdata added.
- ci_tlddb.checkRdapOnlyRest (words() helper; ruff SIM905 flags literal .split()). All ci tests, 69/0, lint ok.
