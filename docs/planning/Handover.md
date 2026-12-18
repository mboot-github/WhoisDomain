# Handover (snapshot 2026-12-18)

## State
- master = a8c9a46 "ZZ cleanup ... (#79)"; contains #74-#79. Version 2.20261218.1, not tagged (release on hold).
- Branch `analyzer-fixes` (this work, to be pushed by the user): analizer/ fixes + docs. No library code changed.

## What analyzer-fixes does
- oneTld: names via library `domainToAscii` (IDNA2008); no more `\w` stripping (cause of the 15 mangled
  Indic ZZ keys); suggestions only for the punycode name; fixed broken `"extend": in"` print; donuts check;
  reads real NULL and old quoted 'NULL' values (`_fromDb`).
- ianaDatabase: plain values + real NULL via parameters; delete statements parameterized.
- ianaCrawler: reads the IANA json export data.iana.org/TLD/v1/tlds.json (specversion 1 checked) instead of
  scraping the web pages (IANA changed its site layout in 2026); txt list tlds-alpha-by-domain.txt as cross-check;
  only active TLDs kept; cache expiry; retry with status check and raise; configured resolver; NXDOMAIN not retried.
  beautifulsoup4 no longer needed.
- pslGrabber: cache expiry, raise_for_status. PSL Level = number of labels (com = 1).
- get_registrars: raise_for_status, types. Makefile: .PHONY, Python >= 3.11 pick, mypy stubs.
  pyproject py311; requirements + idna, requests. vtmp/ removed from git (already gitignored).

## Where work stopped
- Committed on `analyzer-fixes`; user pushes and opens the PR.

## Next steps
1. Push, PR, CI (CI does not lint analizer/; library lint unchanged).
2. ZZ updates from the fresh run (Plan.md): .jo, .bh / البحرين, retired helsinki/juniper/xihuan. New branch.
3. Release tag when the user says so.

## How to run / test the analyzer
- `cd analizer; rm IanaDb.sqlite; make IanaDb.sqlite; make test` (about 2 min: one json + PSL download, DNS lookups).
- Behind the company proxy (Python >= 3.13 strict X.509 + requests uses certifi) the crawl fails;
  test wrapper used: patch `urllib3.util.ssl_` and `urllib3.connection.create_urllib3_context` to clear
  VERIFY_X509_STRICT, and `REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt`. Not in the code.
- Lint: `ruff check analizer/*.py` (ruff 0.17.8), `MYPYPATH=.. mypy --ignore-missing-imports *.py` in analizer/.
- Checks used: `tmp/analyzer/check_db.py`; outputs before/after (old db), fresh-db (html scrape), json-db (json export).

## Gotchas
- Claude's gh is read-only, no GitHub SSH key: user pushes; PR via compare URL. Check remote head after push.
- `git fetch origin` (SSH) fails for Claude: use `git fetch https://github.com/mboot-github/WhoisDomain.git master`.
- IANA type names are fewer now (sponsored / generic-restricted / infrastructure became generic / special-use).
- json rdap urls keep the trailing `/` (the html pages dropped it).

## Files to read first
- `analizer/oneTld.py`, `analizer/ianaCrawler.py`, `analizer/ianaDatabase.py`
- `docs/planning/Spec.md` S10, `Plan.md`, `Tests.md` T28-T35
