# Plan

Open items only. Finished items: [Done.md](Done.md) (move an item there when it is merged).

## Next: live checks (tld data)
- [ ] hm (whois.registry.hm: 43 refused, 80 / 443 timeout) and sy (whois.tld.sy: 43 refused, 80 / 443 open; worked
      2026-12-19, testdata): IANA lists both, no rdap. Still refused in make test 2026-12-21. Recheck in a few days; still down -> private
      registry (S24.3 way)
- [ ] S28.3 kept: sd (both servers time out), xn--55qw42g / xn--zfr164b (test domain conac.cn is not in the tld),
      xn--yfro4i67o: settled in S38 (whois.zh.sgnic.sg). xn--ses554g: settled in S31 (knet, IANA server port 43 timeout)
- [ ] Found in S33: tlds sharing one `_test` (live make test asks the same server twice): am / xn--y9a3aq (amnic.net),
      ir / xn--mgba3a4f16a (nic.ir), sy / xn--ogbpf8fl (tld.sy), co.th / th, xn--55qw42g / xn--zfr164b (conac.cn,
      not in the tld, S28.3), 10 India IDN tlds (nixiregistry.in); only hkirc is known to rate limit
- [ ] make test 2026-12-21 timeouts: gp, ir, pf, ws (jo known dead). May be rate limiting per source IP (user: some
      servers say "try again" without a time limit, so no hard limits): recheck from a quiet state, never mark dead on
      a timeout alone; check whether rdap exists and behaves better for them
- [ ] td: "connect: Network is unreachable" (IPv6) gives WhoisCommandFailed without the "(reason)" text that
      refused / reset get (S32): add it
- [ ] Found in S36 / S37: testdata can hide a registry format change (sg, kz: live answer gave None). Idea: a live
      check (outside CI) that parses each `_test` domain and flags name None / no dates (a scan of make test output
      found kz). Known date-less: nl be at jp bg lu om qa lv sa ae; dz prints `N/A`
- [ ] xn--yfro4i67o (新加坡) and xn--clchc0ea0b2g2a9gcd (சிங்கப்பூர்) extend sg: live check 2026-12-21 -> branch
      sg-idn-servers (S38, T130-T131): zh server fixed, own `_test` for both; move to Done.md when merged
- [ ] Parser gaps seen: nic.mw expiration_date None (registry `expire:` key, extend fr); recheck .sx later (DNS flaky)
- [ ] .cf live check when whois.dot.cf answers again (refused connections 2026-12-18; whois.cmc.iq does not resolve);
      user mailed dot.cf (2026-12-19), waiting for an answer
- [ ] T64: .jo answer format: whois.nic.net.jo resolves but does not answer (dead server, user 2026-12-19);
      on hold, keep the ZZ entry

## Next: code
- [ ] From CLAUDE_TODO: module globals (MY_TLD_INFO, CACHE_STUB, LastWhois, main() globals) -> a client class,
      module functions as thin wrappers around a default instance
- [ ] Manual tests T9-T13 could become CI tests with mocked HTTP
- [ ] Ambiguous dd/mm vs mm/dd dates: per-TLD format needs data on which registries use mm/dd
- [ ] Skipped for now (user asked risk/gain 2026-12-19): lazy TLD regex table (helpers.py MY_TLD_INFO): ~20 ms of
      ~220 ms import, 4 entry points + lock + merge order to handle

## Release
- [ ] Before the tag: rename README `## next release (not yet published)` to `## <version>` (S8.12, T62); copy the
      section to docs/Updates.md (S17.5), drop the oldest README release section (S17.6); version.py in the release PR
- [ ] T46 on a real tag: next release's Docker job (retry only shows if PyPI lags; not seen at 2.20261218.2)
- [ ] Analyzer rerun before or after the release (`cd analizer; rm IanaDb.sqlite; make IanaDb.sqlite; make test`)

## Housekeeping (user)
- [ ] Remote branches cli-argparse (#124), cli-r-f-fix, cli-ruleset-domain, zz-server-diff, donuts-rdap-only,
      docs-after-132, rdap-only-rest, docs-after-135, unicode-alias-keys, docs-after-137, whois-refused-reset,
      docs-after-139, hk-idn-test-domain, docs-after-141, hkirc-quota, docs-after-143, hk-dnssec, docs-after-145, sg-bg-dnssec,
      docs-after-147, kz-layout
      merged: user to delete
- [ ] Root `vtmp/bin/python` points to a missing python3.11: `rm -rf vtmp; make mypy` recreates it

## Waiting / decided not now
- [ ] Later (user, 2026-12-19): tell Home Assistant whois integration maintainers about the new release (they pin 2.20260806.3)
- [ ] whois `registrant_country` to ISO codes: decided NOT now (2026-12-18)
- [ ] `.fi` / `.br` / `.is`: rdap has no registrar entity; whois has it for .fi. Whois fallback when
      registrar empty was declined; revisit if users ask
- [ ] Many ccTLDs have no rdap server (de, jp, it, es, se, dk, ch, at, be, eu, io, co, me, ...): whois only
- [ ] whodap gaps (fn only, no org/JSContact/publicIds/cc): consider upstream issue/PR
