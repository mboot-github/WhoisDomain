# Conversation 2026-12-18

1. Inspected project; CI lint failed on master. Cause: unpinned ruff 0.17.8 with `preview = true`
   added RUF105 (noqa -> ruff: ignore) and ICN001 (`import datetime as dt`). Not a Python version issue.
2. Checked Home Assistant core: requires Python >= 3.14.2, pins whoisdomain==2.20260806.3,
   calls `query(..., whoisOnly=True)`. Decision: raise minimum to 3.11 (3.10 EOL Oct 2026).
3. Branch `ci-ruff-py311` (#74): ruff pinned, no --fix, migrated comments (incl. renamed rule names
   in 0.17.8), py311 target, matrix 3.11-3.14. Added basic live lookup of google.com (user: avoid
   extensive live tests, whois servers rate limit).
4. Local live test failed: company TLS-inspecting proxy CA certs lack critical basicConstraints,
   Python >= 3.13 strict X.509 rejects them; httpcore2 sets VERIFY_X509_STRICT on Linux, so
   SSL_CERT_FILE / truststore injection do not help. Found: rdap client created outside try -> no
   whois fallback, and recreated per query.
5. Branch `rdap-truststore` (#75): fallback fix, client cache, `useTruststore` option (no HA impact),
   registrar name before email, `DataResponse.__repr__`, survey of ~70 domains, raw registrar
   fallback (vCard org, JSContact for .kr), `registrar_iana_id`. Whois fallback on empty registrar: declined.
6. Country of origin: rdap mapping returned the address/phone. Raw data has vCard `cc` (kept when
   redacted), JSContact countryCode, or a country name. Branch `rdap-country` (#76): ISO codes,
   `registrar_country`, generated name table. User bumped version to 2.20261218.1 and started README entry.
7. All three PRs merged. Whois country codes: not now.
8. Created docs/planning on branch `docs-planning`.
9. Analyzer branch pushed, CI green (run 50301218040). Makefiles reviewed: PyPI + GitHub release
   already on tag; Docker push still manual (Docker Hub has only `:latest`, 2026-08-05; the
   `whoisdomain-VERSION` tag of make was a separate repo name, never pushed). Branch
   `ci-docker-release`: docker job (wait PyPI, smoke test, multi-arch push :TAG + :latest).
   Local docker build blocked by TLS proxy (alpine CDN), so untested locally.
10. actionlint clean. Proxy workaround: BuildKit secret `cacert` (optional, not in image),
    `CACERT=` in Makefile.docker. Local smoke test found bug: `-j` crashed on `updated_date`
    (datetime) -> `json.dumps(default=str)`. Published 2.20260806.3 image also fails behind proxy
    (rdap client outside try, fixed in #75). Smoke test would have blocked the release.

Working notes: Claude's gh is read-only and has no GitHub SSH key; user pushes via git SSH and
opens PRs in the browser. Files for the user go in ./tmp (gitignored).
