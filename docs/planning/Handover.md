# Handover (snapshot 2026-12-18)

## State
- master = 3663651 "Rdap country (#76)"; contains #74, #75, #76. Version 2.20261218.1 (not tagged yet).
- CI green on 3.11-3.14 (lint, smoke, offline rdap test, live google.com lookup on 3.14).
- This branch `docs-planning`: docs only.

## Where work stopped
- All planned code merged. Next step is the release tag.

## Next steps
1. `git tag 2.20261218.1 origin/master && git push origin 2.20261218.1` (user does pushes) -> publish workflow.
2. Check release workflow run; then release/artifact cleanup check (see global rules).
3. Pick from Plan.md "Open questions".

## Open decisions
- whois `registrant_country` to ISO codes: not now.
- Whois fallback when rdap registrar is empty (.fi): declined for now.

## How to run / test
- Lint: `pip install ruff==0.17.8 && ruff check whoisdomain/ && ruff format --check whoisdomain/`
- Types: `mypy --strict whoisdomain/` (with types-redis, types-requests, python-dateutil)
- Offline rdap parsing: `pip install . && python tests/ci_rdap_registrar.py`
- Live: `python tests/ci_live_lookup.py` (behind the company proxy use `whoisdomain.query(..., useTruststore=True)`)
- Whois regression offline: `TEST_WHOIS_PYTHON=$PWD/testdata ./test2.py --whoisOnly -d <domain>`
  for each `testdata/<domain>/input`; compare output with master.
- Country table: `bin/make_country_codes.py > whoisdomain/strings/countryCodes.py` (needs iso-codes package).

## Gotchas
- Claude's gh token is read-only; no GitHub SSH key. User pushes; give commands, PRs via compare URL.
  Check the remote head after the user pushes (pushes raced with local commits twice).
- Local Python 3.14 + company proxy: rdap fails without `useTruststore` (proxy CA not RFC 5280 strict).
- System pip is PEP 668 locked: use a venv. `whois` binary not installed locally.
- ruff preview rules change between versions; bump the pin deliberately and check renamed rule names.
- whodap keys are `WHOISKeys` (str Enum); plain str keys work.
- testdata whois inputs are old; registrar differences vs live rdap are often real changes.

## Files to read first
- `whoisdomain/whois_rdap.py` (client cache, registrar/country from raw)
- `whoisdomain/__init__.py` `q2()` (rdap first, whois fallback)
- `tests/ci_rdap_registrar.py`, `.github/workflows/lint.yml`
- `docs/planning/Spec.md`, `Plan.md`, `Tests.md`
