# Conversation 2026-12-19

## Repo cleanup R16 (branch repo-cleanup)
- #106 merged (after release). User: cleanup as proposed, and remove Future.txt too (whois is dying, no investment there).
- Removed: test.db, sqlitekvstore.py-xx, pylint.txt, TODO, CLAUDE_TODO (points moved to Plan.md), t1.py, t2.py, test1.py,
  testProc.py, Future.txt, bin/jj.sh, bin/test.py, bin/test_adjust.py, tests/Makefile + legacy tests/ scripts, whoisdomain-memory-soak/.
- Kept test3.py: main() is simplistic unless argv[0] is test2.py, so test3 tests the cli mode (proposal was wrong there).
- Makefile.tests: test1 target removed.
