# whoisdomain [![Spectra Assure Community Badge](https://secure.software/pypi/badge/whoisdomain)](https://secure.software/pypi/packages/whoisdomain)

- A Python package for retrieving WHOIS information of DOMAIN'S ONLY.
- Python >=3.11
- requirements:
    - whodap>=0.2.0 [![Spectra Assure Community Badge](https://secure.software/pypi/badge/whodap)](https://secure.software/pypi/packages/whodap).
    - tld>=0.13.2 [![Spectra Assure Community Badge](https://secure.software/pypi/badge/tld)](https://secure.software/pypi/packages/tld/0.13.2/tld-0.13.2-py2.py3-none-any.whl).
    - redis (optional, `pip install whoisdomain[redis]`) [![Spectra Assure Community Badge](https://secure.software/pypi/badge/redis)](https://secure.software/pypi/packages/redis).
- v1 uses only whois and is no longer maintained.
- v2 uses whodap to first retrieve info with rdap; if rdap has no answer it falls back to the classic whois cli.
  * This package will not support querying ip CIDR ranges or AS information.
  * This was a copy of the original DanyCork 'whois'.
      * Significantly refactored in 2023 (v1).
      * RDAP adding in 2026 (v2).
      * The v1 output is still compatible with DanyCork 'whois'.
      * the v2 will move away from strict compatibility.

Notes:

 - Rdap servers only know about the real IANA domain, the concept of first level domains is not supported when using rdap requests.

---

## Notes

### A) https://en.wikipedia.org/wiki/WHOIS

On January 19, 2023, ICANN opened voting on a global amendment to all its registry and registrar agreements. In it they defined an RDAP Ramp-Up Period of 180 days starting with the effectiveness of this amendment. 360 days after this period is defined as the WHOIS Services Sunset Date, after which it is not a requirement for registries and registrars to offer a WHOIS service and instead only an RDAP service is required. All voting thresholds were met within the 60 day voting period and the amendment was approved by the ICANN Board. The date for WHOIS Sunset for gTLDs was set as 28 January 2025.[47]

### Versioning

  * I will start versioning at 1.x.x
     * the second item will be YYYYMMDD,
     * the third item will start from 1 and be only used if more than one update will have to be done in one day.

Versions `1.x.x` will keep the output compatible with Danny Cork.

Versions `2.x.x` will add a dependency on whodap and use rdap based whois data before consulting historical whois.

### Releases

  * Releases are available at: [Pypi](https://pypi.org/project/whoisdomain/)

Pypi releases can be installed with:

  * `pip install whoisdomain`

The release notes of a version are its section `## <version>` under Updates below
(before tagging, rename `## next release (not yet published)` to the version, and copy that section to the end of
[docs/Updates.md](docs/Updates.md), which keeps the full history; the README keeps the 2 most recent releases:
drop the oldest one at each release).

---

## Features
  * See: [Features](docs/Features.md)

## Dependencies
  * optional: the command line "whois" of your distribution; it is used when rdap has no answer (or with `whoisOnly`),
    and this library parses its output

### Notes for Mac users
  * it has been observed that the default cli whois on Mac is showing each forward step in its output, this makes parsing the result very unreliable.
  * using a brew install whois will give in general better results.

### Issues
  * see [Issues](docs/Issues.md)

## Docker release
  * See [Docker](docs/Docker.md)

## Usage example
  * See [Usage](docs/Usage.md)

## whoisdomain
  * the cli `whoisdomain` is  documented in [whoisdomain-cli](docs/whoisdomain-cli.md)

## ccTLD & TLD support

Most `tld's` are now autodetected via IANA root db,
see the Analizer directory and `make suggest`.

  * see the file: [tld_regexpr](./whoisdomain/tldDb/tld_regexpr.py)
  * for python use:  `whoisdomain.validTlds()`
  * for cli use `whoisdomain -S`

---

## Support
 * Python 3.11 to 3.15 (tested in CI)

## Author's
  * See: [Authors](docs/Authors.md)

---

## Updates
  * the 2 most recent releases and the next one; see [Updates](docs/Updates.md) for the full history of changes.

## 2.20261218.1
- python 3.11 is now the minimal version (3.10 is end of life)
- CI: ruff pinned and run without `--fix`; test matrix 3.11 - 3.14; basic live lookup of google.com
- rdap: a network or TLS error while setting up rdap now falls back to whois instead of raising
- rdap: the rdap client is created once per process instead of on every query
- new option `useTruststore` / `--useTruststore`: rdap verifies certificates with the OS trust store (truststore),
  for TLS-inspecting proxies whose CA certificates fail the strict checks of Python >= 3.13
- rdap registrar: prefer the registrar name over email/phone;
  fall back to the raw response (vCard fn/org, JSContact as used by .kr) when whodap finds no name
- new field `registrar_iana_id` (rdap only): IANA Registrar ID, "" when not published (most ccTLDs);
  registries use 9999 / 0000 for their own or local registrars
- rdap `registrant_country` is now an ISO 3166-1 alpha-2 code or "" (was the full, often redacted, address or a phone number);
  taken from the vCard `cc` parameter, JSContact `countryCode`, or the country name mapped to a code
- new field `registrar_country` (rdap only): ISO 3166-1 alpha-2 code of the registrar, "" when not published
- internationalized and right-to-left domains: every domain is now cleaned and converted to punycode (IDNA2008)
  before the lookup, for rdap and whois alike:
  invisible direction marks (U+200E, U+200F, ...) are removed, so names copied from right-to-left text work;
  U+200C (ZWNJ, used in Persian names) is kept, Python's IDNA2003 codec dropped it and looked up a different domain;
  unicode TLDs such as `مصر` or `پاکستان` are recognized; rdap now works for unicode domains.
  The `internationalized` option has no effect any more (always on); `tld` is now returned in punycode
  for internationalized TLDs (e.g. `xn--kprw13d` instead of `台湾`).
- new exception `WhoisInvalidDomainError` when a domain cannot be converted (with `simplistic` the Domain carries the message)
- tld table cleanup: removed 18 overridden duplicate entries (no effect, the last one was always used) and
  15 broken Indic IDN keys (generated with the vowel signs stripped, never matched a real domain)
- `.in` and 8 Indian IDN TLDs (e.g. `.भारत`, `.بھارت`) pointed to `whois.registry.in`, which no longer exists;
  now `whois.nixiregistry.in` (as listed by IANA), so whois lookups for these work again
- whois parser: privacy strings ("hidden", "None", ...) are matched only in the value of a line and as whole words;
  before, `hidden-valley.com` or a name server `ns1.hidden.net` was dropped and the query returned None
- dates with a timezone offset are now converted to UTC correctly; on a non-UTC host they were off by the host offset
- invalid domain names (leading/trailing `-`, empty label, spaces, `/`, `:`) raise `WhoisInvalidDomainError`
  before any lookup; `-hevil.com` was passed to the whois cli as the option `-h evil.com`
- cli: `-j` no longer crashes on datetime fields such as `updated_date`
- cli: the long options `--Version` and `--SupportedTld` work (only `-V` / `-S` did)
- cli: `-I` / `--IgnoreReturncode` now has effect (was accepted but ignored)
- release: a tag must equal `whoisdomain/version.py`, checked before anything is published
- Docker: each release publishes `mbootgithub/whoisdomain:<version>` and `:latest` (amd64 + arm64) to Docker Hub

## 2.20261218.2
- requires whodap >= 0.2.0 (was declared as >= 0.1.16, which does not work); redis as extra: `pip install whoisdomain[redis]`
- `from whoisdomain import *` works without redis installed
- `.cf`: domain name pattern added (every `.cf` lookup returned no data); `.iq`: whois server name fixed
- `.bh` and `.البحرين` use the new server whois.bhregistry.bh; `.jo` now has a whois server (whois.nic.net.jo);
  `.helsinki`, `.juniper` and `.xihuan` were retired by IANA and removed
- a whois date in an unknown format no longer fails the whole query: that date is None and a warning is logged;
  new option `strictDates=True` raises `UnknownDateFormatError` as before (the `whoisdomain` cli keeps raising).
  More formats parse: a trailing ` UTC` / ` GMT`, more than 6 fraction digits; `.ml` falls back to the general formats
- cache: quota, rate limit and error answers are no longer cached (they hid the real answer for 48 h);
  `DBMCache` and `RedisCache` entries now expire (`cache_max_age`, default 48 h; old dbm entries count as expired)
- a `ParameterContext` reused for several queries is no longer changed by a query
  (the whois server of the first TLD was used for the next domain)
- `parse_partial_response` works without `ignore_returncode` (the killed whois process counted as a failure)
- `WhoisExceptionError`, the base class of all whoisdomain exceptions, can be imported from `whoisdomain`
- cache: expired entries are removed (the in-memory cache only grew); the json cache file is written atomically;
  the default cache follows `cache_file` / `cache_age` of each query (the first query's values were kept)
- rdap results like whois results: `name` and `name_servers` lower case, `tld` set (e.g. `co.uk`),
  dates naive UTC (were sometimes timezone-aware or a string); `registrant` prefers the organization over the email
- `get_last_raw_whois_data()` returns the data of the calling thread's last query (threads overwrote each other)
- `ProcFunc` / `remoteQ2`: the child uses the caller's `ParameterContext` (it used the defaults),
  a domain without result no longer fails, the child is restarted on every kind of lost connection
- Python 3.15 supported (CI tests 3.11 - 3.15)
- Docker: the image is based on `python:3.15.2-alpine3.25`, pinned by digest (was the moving `python:alpine`);
  the Docker Hub page shows this README
- release: the GitHub release is created after PyPI has the version; its notes are this section only

## next release (not yet published)
- whois cli not installed (or `cmd` not found): a clear `WhoisCommandFailedError` "whois command not found: ..."
  instead of "stdbuf: failed to execute process" (or a `FileNotFoundError` without stdbuf); in simplistic mode the
  same text in `_exception`
- rdap: a redacted contact value (`REDACTED FOR PRIVACY`, `REDACTED REGISTRANT`, `DATA REDACTED`, ...) is no
  longer returned as registrant / admin / abuse contact / registrar unless `withRedacted=True`, like whois;
  `_rdap_` keeps the answer as received. `REDACTED REGISTRANT` and `DATA REDACTED` also count as redacted in whois
- `IgnoreStrings` / `IgnoreStringsAdd` exported, like `NoneStringsAdd` and `QuotaStringsAdd`
- cli: `-H` / `--having` removed (accepted but never had an effect); `-r` / `--reg` now in the usage text
- dead code removed (unused module tldDb/groupers.py, `WhoisRdap.fld()`, commented-out code); no change in results
- whois parser: an empty field (e.g. `Name Server: ` or `Domain Status: ` as GANDI sends them) no longer takes the next
  line as its value (`.net` via GANDI gave `dnssec:` / `name` as name servers and `Domain Status:` as a status);
  a value on an indented next line (`.nl` registrar) still works
- parser regression test in CI over all testdata domains
- cli: `-h` and the new `--help` exit 0 (was 1); an unknown option prints the error and exits 2; `-h` documents
  -t, -T, --withRedacted, --withPublicSuffix, --extractServers, --stripHttpStatus, --withNoIgnoreWww
- docs updated for v2 (Usage, Features, whoisdomain-cli, Updates, Authors); unused docs/index.html removed
- rdap rate limit (HTTP 429): rdap is skipped for that TLD during a cooldown (the server's `Retry-After`, else 60 s,
  at most 1 hour) and the query goes to whois at once instead of asking the rdap server again; with `rdapOnly=True`
  (no whois fallback) it waits and retries up to 2 times (`Retry-After` up to 10 s, else 1 s and 2 s)
- faster `import whoisdomain`: whodap / httpx2 are imported on the first rdap query, `tld` only for `withPublicSuffix`
- IANA special-use domain names (`.test`, `.local`, `.localhost`, `.example`, `.invalid`, `.alt`, `.onion`, `home.arpa`,
  `service.arpa`, ...) raise the new `WhoisReservedDomainError` (a `WhoisExceptionError`) naming the RFC, without any
  network lookup; simplistic mode: the message in `_exception`. `.onion` gave `WhoisPrivateRegistryError` before
- 81 tlds whose whois server is gone and that IANA lists without whois (rdap only, e.g. the Google tlds, `.global`,
  `.pro`, `.zip`): marked private registry. The default query answers from rdap as before; `whoisOnly=True` now gives
  `WhoisPrivateRegistryError` instead of a failing whois command
- `.gi`, `.sc`, `.win`: whois servers updated to the ones IANA lists (the old names no longer resolve)
- `.aco`, `.gdn`, `.gea`, `.gop`, `.fj` (rdap only) and `.iq` / `.عراق`, `.gq` (no rdap): their whois servers are dead
  also at IANA (NXDOMAIN, refused, or "this TLD has no whois server"): marked private registry
- cli: options parsed with argparse instead of getopt. `-D` / `--Directory` works (it checked the directory but tested
  nothing); `--rdapOnly` with `--whoisOnly` and words without an option (`whoisdomain google.com`) now exit 2 with a
  message (were accepted, or ignored with exit 1); `-h` shows the argparse help. Print-and-exit options act in a fixed
  order (-h, -V, -S, -T, -C), no longer in argument order; `-f` wins over `-a` / `-r` / `-t` wherever it is
- cli: `-R` shows the regex (or finder arguments) of each rule instead of `<function ...>`, and works with a domain
  (`-R -d google.com` shows the rules of `com`); an unsupported tld gives a message and exit 1. `-f` reads any file
  name (only `-D` keeps the `.txt` filter)
- whois servers: 42 tlds whose ZZ server no longer serves them ("tld not supported" at the old uniregistry / tucows /
  afilias / donuts names, "does not exist" at centralnic) now use the server IANA lists (checked live), e.g. `.fun`,
  `.online`, `.store`, `.tech`, `.audio`, `.help`, `.sexy`; `.gf` / `.mq` moved to AFNIC (fr format). 101 more use
  the IANA name of the same backend
- 236 Donuts / Identity Digital tlds (`.academy`, `.agency`, `.email`, ...): whois.donuts.co answers "TLD is not
  supported" for all of them (checked live) and IANA lists no whois server: marked private registry (rdap only). The
  default query answers from rdap as before; `whoisOnly=True` gives `WhoisPrivateRegistryError` instead of an empty
  result
- 127 more tlds that IANA lists without whois (rdap only) whose whois server failed a live check: no answer on port 43
  (the Amazon, GMO / Japanese brand and NIC.br tlds, `.book`, `.jobs`, `.free`, ...), "TLD is not supported" (`.apple`,
  `.zara`, `.juegos`, `.forex`, ...) or no data (`.desi`, `.versicherung`): marked private registry (rdap only), also
  their unicode names (`.アマゾン`, `.商店`, ...). `.uk`, `.za`, `.cd`, `.sl`, `.et`, `.kred`, `.health` still answer
  whois and are unchanged
- tld database: the 118 unicode tld keys (`онлайн`, `台灣`, `网址`, ...) removed; lookups always use the punycode
  form, so unicode domains work as before. A unicode key no longer overrides the data of its punycode key (an
  external dict with a unicode key still overrides on purpose). `.онлайн` (`xn--80asehdb`) had no whois server
  this way and now uses whois.nic.xn--80asehdb; `get_TLD_RE()` / `validTlds()` / `-S` list punycode names only
- whois server refuses or resets the connection without an answer: `WhoisCommandFailedError` "whois server did not
  answer (Connection refused)" instead of `FailedParsingWhoisOutputError` (simplistic: in `_exception`); an answer
  received before a reset is still parsed. "Network is unreachable" (e.g. IPv6 without a route) gets the same message
- `.hk` / `.香港`: `name` no longer includes the "Bundled Domain Name: ..." part of the line; `.香港` has its own test
  domain (`-t` / `make test` no longer asks whois.hkirc.hk twice in a row)
- `.hk`: the whois.hkirc.hk rate-limit answer ("Please maintain at least 10-second time ...") gives
  `WhoisQuotaExceededError` instead of `FailedParsingWhoisOutputError`, and is not cached
- `.hk` / `.香港`: `dnssec` is True for signed domains (the value is on the line after `DNSSEC:`)
- `.sg`: SGNIC changed its whois answer to the ICANN layout; the old rules found nothing (the query returned None).
  Name, dates, registrar, registrant, name servers, status and `dnssec` are read again
- `.bg`: `dnssec` is True for `DNSSEC: active` (`inactive` stays False)
- `.kz` / `.қаз`: whois.nic.kz pads its keys with dots; registrar, creation / updated / expiration date, name servers,
  status and registrant were not found and are read again (expiration date is new)
- `.ac.uk`: whois.nic.ac.uk (Jisc, run by CentralNic) answers in the ICANN layout; the old rules found nothing (the
  query returned None). Name, dates, registrar, registrant, name servers, status and `dnssec` are read again
- `.公益` / `.政务` (`xn--55qw42g` / `xn--zfr164b`): whois server whois.conac.cn replaced by the one IANA lists
  (whois.nic.<tld>, CNNIC): whois.conac.cn still answers but its data stopped in 2024 (expiry dates in the past)
- `.sa` / `.السعودية`: SaudiNIC changed its whois answer; registrant and name servers are read again
- `.com.ru` / `.spb.ru`: whois server whois.flexireg.net (the registry of these zones) instead of whois.nic.ru, which only
  knows domains registered via RU-CENTER; status, dates and country come in the ICANN layout
- `.gov.uk`: no whois server any more (whois.gov.uk is gone, whois.nic.uk only describes gov.uk itself): private registry
- `.bg` / `.бг`: `name` is the domain only (was `register.bg (register.bg)`), up to 10 name servers (was 4); `.бг` uses
  the rules of `.bg` (name servers were not found)
- `.dz` / `.الجزائر`: registrant is read
- `.com.ru` / `.spb.ru`: the text "Personal data, can not be publicly disclosed ..." is no longer returned as registrant
  (unless `withRedacted=True`); `.msk.ru`, `.nov.ru`, `.msk.su`, `.ru.net` added (same registry): a query gave the zone
  itself before
- `.mw`: parsed like `.cz` (same server software): expiration date and registrant are read, creation / updated date are
  the ones of the domain (were taken from a contact, or not found)
- rdap for `.af`, `.ch`, `.ga`, `.ki`, `.kn`, `.li`, `.qa`, `.sb`, `.sd`, `.sy` / `.سورية`, `.td`, `.ve`: their rdap servers
  work but are missing in the IANA list; used now, as whois does not answer there (or has no dates, `.qa`); the `.ve` server is not always reachable
- rdap: when the registrar's rdap server (asked after the registry's, via its link) fails, is rate limited, times out or
  sends no domain, the registry's answer is used; before, the whole rdap answer was dropped (whois fallback, or None
  with `rdapOnly=True`), and a registrar's HTTP 429 stopped rdap for the whole tld (e.g. `.com`) during the cooldown
- whois: `registrar_iana_id` is filled from `Registrar IANA ID:` (was rdap only); "" when the server sends no number
