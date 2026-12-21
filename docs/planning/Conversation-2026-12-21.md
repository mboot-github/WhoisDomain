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
