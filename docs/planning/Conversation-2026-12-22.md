# Conversation 2026-12-22

## Test domains, bg / dz / sa rules, recheck (branch test-domains-idn-rules)
- Status: #160 (docs-after-159) merged, no open PRs / issues; 7 CI artifacts, all 2026-12-18 -> no cleanup.
- User: fix the flagged test domains, check bg / dz / sa IDN rules, recheck hm / sy + timeouts, explain registrar_iana_id.
- Fixed: vg, tw, com.ru / spb.ru (server whois.flexireg.net), gov.uk (no server: private), فلسطين (own domain).
- IDN tlds now extend bg / dz / sa. sa itself was broken (new layout: no registrant / name servers); bg name was
  "register.bg (register.bg)" and stopped at 4 name servers.
- Recheck: the 8 reset tlds (xxx, yoga, 6 IDN), ati.tn, ws, .香港 ok. hm, sy, فلسطين refused. bbc gp gs ht ir nf ss td
  pf jo no port 43 answer. hk reset (known rate limit), sx no DNS here.
- whois.nic.uk announces the end of .uk whois on 2027-05-11 -> Plan.
- ruff, mypy, all offline ci tests, bin/test.sh 80/0. Spec S43, T138-T140.

## registrar_iana_id from whois (branch registrar-iana-id)
- #161 merged (78de0a5 = branch tree). User: do registrar_iana_id as `com` rule.
- Rule + Domain field; digits only (nic.sx sends "not applicable"). 16 testdata outputs changed, only that field.
  Spec S44, T141. Handover updated here.

## Small fixes (branch small-parser-fixes)
- #162 merged (84692a9 = branch tree). User: Flexireg redacted text, .mw expiration date and the other small things.
- .mw is a FRED server like .cz (extend cz): fr rules also gave a contact's creation date. msk.ru nov.ru msk.su ru.net
  added. rdap.nic.sd / .sy / .td work but are not in the IANA bootstrap file: EXTRA_RDAP_SERVERS. Own test domains for
  th, հայ, سورية, ایران, 12 India IDN tlds (registry's name in the local script). Spec S45, T142-T145.

## rdap scan (branch rdap-scan)
- #163 merged (86bf316 = branch tree). User: do the rdap.nic.<tld> scan.
- First run invalid (TLS setup: every host failed, also td); second run with a truststore context found td / sy as expected
  plus about 30 more. Compared with whois: added only af ch ga ki kn li qa sb ve. Spec S46, T146-T147.

## Registrar rdap server fails (branch rdap-scan)
- User: continue. The dm / us / vu `ldhName` exception came from the registrar's server (MarkMonitor, parallel queries), not the
  registry: whodap drops the registry's answer then. Fixed with a DNSClient subclass; also no tld cooldown for a
  registrar's 429. Spec S47, T148.

## Release prep 2.20261222.1 (branch release-2.20261222.1)
- #164 merged (600f434 = branch tree). whodap issue text in ./tmp/whodap-issue.md (not in git), user posts it.
- Analyzer rerun (scratch copy): `.web` new -> added; fj / gq as before. version.py, README section, Updates.md, Docker.md.
  Build, twine, clean install, all offline checks, live whois sample ok. Spec S48, T149-T150. User merges, then tags.

## After release 2.20261222.1 (branch after-2.20261222.1)
- #165 merged (b8dc25d), user tagged. All 5 jobs ok at the first attempt; PyPI, GitHub release, Docker Hub checked (T151).
- CI rule: 9 releases, 10 artifacts, oldest 2026-12-18 -> nothing to clean (first ones pass 14 days on 2027-01-01).

## whodap PR 53 checked
- User posted the issue (pogzyb/whodap#52); upstream answered with PR #53 (draft) and asked for a check.
- Tested 8d231fc: all issue cases ok, sync + async; tests/ci_rdap_429.py passes also without RegistryFirstClient; live com / org ok.
  Still raise (as before the PR): registrar body not UTF-8, malformed `links`. Reply draft: ./tmp/whodap-pr53-reply.md (not in git).
