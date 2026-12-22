# Plan

Open items only. Finished items: [Done.md](Done.md) (move an item there when it is merged).

## Next: live checks (tld data)
- [ ] hm (whois.registry.hm: 43 refused, 80 / 443 timeout; IANA lists it, no rdap): refused 2026-12-21 and 2026-12-22.
      Recheck in some days; still down -> private registry (S24.3 way), user decides. sy whois also refused, but
      rdap.nic.sy works and is used (S45.3)
- [ ] xn--ygbi2ammx (فلسطين): whois.pnina.ps (IANA) refuses 43 / 80 / 443 (2026-12-22), no rdap: recheck with hm
- [ ] uk: whois.nic.uk banner: "WHOIS service for .UK will cease on 11th of May 2027" -> uk, co.uk (and other
      Nominet zones) private (rdap only) before that date; check that rdap answers for them
- [ ] No port 43 answer 2026-12-21 and 2026-12-22 (IPv4 timeout; not judged dead): rdap in the IANA bootstrap: bbc gs ht
      nf ss; rdap added in S45.3: sd td; no rdap: gp ir pf jo
- [ ] dm us vu, India IDN: rdap servers answer, but the library gives None for them (S46.3). dm / us / vu: exception
      "'DomainResponse' object has no attribute 'ldhName'" (whodap or our code: a nested object without ldhName?); may
      also hit tlds IANA lists. India: lookup is ok, query() gives None. Whois is used instead, so low urgency
- [ ] ve: rdap.nic.ve is unstable (2026-12-22: answered 3 times, then TLS errors on 6 tries); whois times out. Recheck
- [ ] td: next `make test` (live) should show "did not answer (Network is unreachable)" (S39, T132 offline pass)
- [ ] .الجزائر: no registered domain found, `_test` stays nic.dz (same server)
- [ ] Recheck .sx later (DNS flaky)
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
