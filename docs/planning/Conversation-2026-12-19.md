# Conversation 2026-12-19

## Repo cleanup R16 (branch repo-cleanup)
- #106 merged (after release). User: cleanup as proposed, and remove Future.txt too (whois is dying, no investment there).
- Removed: test.db, sqlitekvstore.py-xx, pylint.txt, TODO, CLAUDE_TODO (points moved to Plan.md), t1.py, t2.py, test1.py,
  testProc.py, Future.txt, bin/jj.sh, bin/test.py, bin/test_adjust.py, tests/Makefile + legacy tests/ scripts, whoisdomain-memory-soak/.
- Kept test3.py: main() is simplistic unless argv[0] is test2.py, so test3 tests the cli mode (proposal was wrong there).
- Makefile.tests: test1 target removed.

## Dead code (same branch, before the PR)
- User: inspect, remove dead code before the PR. vulture (60%) + eradicate on whoisdomain/.
- Removed: tldDb/groupers.py (never imported), WhoisRdap.fld, main.showAllCurrentTld, DataContext.originalDomain,
  -H/--having (getopt accepted it, nothing used it), the TODO string after usage(), commented imports/code, CLAUDE notes.
- IgnoreStringsAdd was unused inside the package: exported (with IgnoreStrings) like its None/Quota siblings.
- Checks: ruff, mypy, all offline CI tests, testdata parse identical to master, -r usage, -H rejected.
