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
