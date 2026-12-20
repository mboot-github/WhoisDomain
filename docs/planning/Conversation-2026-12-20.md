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
