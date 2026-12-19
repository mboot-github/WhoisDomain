# Updates

## 1.20230627.2
  * add Kenia proper whois server and known second level domains

## 1.20230627.3
  * add rw tld proper whois server and second level ; restore mistakenly deleted .toml file

## 1.20230627.3
  * additional kenia second level domains

## 1.20230712.2
  * tld .edu now can have up to 10 nameservers; remove action on pull request

## 1.20230717.1
  * add tld: com.ru, msk.ru, spb.ru  (all have a test documented), also update the tld: ru, the newlines are not needed.

## 1.20230717.2
  * add option to parse partial result after timout has occurred (parse_partial_response:bool default False); this will need `stdbuf` installed otherwise it will fail

## 1.20230718.3
  * fix typo in whois server hint for tld: ru

## 1.20230720.1
  * add gov.tr; switch off status:available and status:free as None response, we should not interprete the result by default (we can add a option later)

## 1.20230720.2
  * fix server hints for derived second level "xxx.tr", add processing "_test" hints during 'test2.py -a'
  * add external caching framework that can be overridden for use of your own caching implementation
  * renaming various vars to mak them more verbose
  * preparing for capturing all parameters in one object and parring that object around instead of many arguments in methods/functions
  * switch to json so we dont need a additional dependency in ParamContext
  * finish rework args to ParameterContext, split of domain as file

## 1.20230803.1
  * frenzy refactor-release

## 1.20230804.1
  * testing

## 1.20230804.2
  * testing after remove of leading dot in rw second level domains

## 1.20230804.3
  * simplefy cache implementation after feedback from `baderdean`
  * "more lembas bread", refactor parse and query
  * remove option to typecheck CACHE_STUB, use try/catch/exit instead, does not work when timout happens, removed ;-(
  * refactor doQuery create processWhoisDomainRequest, split of lastWhois

## 1.20230806.1
  * testing done, prep new release: "more lembas bread"
  * bug found with the default timeout: if no timeout is specified the program fails: all pypi releases before 2023-07-17 yanked

## 1.20230807.1
  * fix default timeout
  * add DummyCache, DBMCache, RedisCache with simple test in testCache.py, testing custom cache options

## 1.20230811.1
  * replace type hint | with Union for py3.9 compat; switch off experimental redis tools
  * switch off 3.[6-8] minimal is 3.9 we test against
  * start working on dataContext;
  * add more \_test items; reorder parts of tld_regexpr;
  * propagate all meta domains servers as they are not inherited, testing , some domains have been retracted mboot; 2023-08-23;
  * add suggestion from baderdean to parse fr domains with more focus on ORGANISATION
  * 2023-08-24: mboot: more \_test added to tld
  * verify all \_test on whois.nic.<tld> \_test: nic.<tld> fix where needed; remove some abandoned tld's

## 1.20230824.1
  * mboot; to combine all new tests and changes, "the galloping Chutzpah release"

## 1.20230824.5
  * mboot; fix missing module in whl
  * restore python 3.6 test as i still use it on one remaining app with python 3.6 (make testP36)
  * finalize verification of all tld's in iana, add test where this can be auto generated from whois.nic.<tld> 2023-08-28; mboot

## 1.20230829.1
  * mboot; all \_test now work, using analizer tool to verify that iana tld db web site and tl-regexpr match
  * add DEBUG to all verbose strings
  * remove tldString and dList and domain , all go via dc (dataContect) now
  * run tests and add new TODO
  * moving all TLD_RE activities to tldInfo.py, and all exported helper funcs to helpers.py
  * thinking about adding more complicated nested regex extractors to target contact info
  * start with dependency inject: parser is passed as arg
  * add cli interface to dependency inject, rightsize after test
  * finish dependency inject move Domain create outside
  * prep for other types or regex; all simple regex strings in tld_regexpr.py now need R() around them
  * use currying to make all regex strings into function cal in whoisParser.py; all regexes in tld_regexpr.py are now converted on import to function calls via R()
  * update tld: sk to use contextual extract, test with google.sk
  * add findFromToAndLookForWithFindFirst contextual search based on a previous findFirst, used in "fr" tld, example google.fr, {} is used to add to fromStr

## 1.20230904.1
  * only on pypi-test

---

## 1.20230906.1
  * introduce parsing based on functions
  * allow contextual search in splitted data and plain data
  * allow contextual search based on earlier result
  * fix a few tld to return the proper registrant string (not nic handle)
  * introduce parsing based on functions, allow contextual search in splitted data and plain data, allow contextual search based on earlier result; fix a few tld to return the proper registrant string (not nic handle)

### 1.20230913.1
  * if you have installed `tld` (pip install tld) you can enable withPublicSuffix=True to process untill you reach the pseudo tld.
  * the public_suffix info is added if available (and if requested)
  * example case is: ./test2.py -d www.dublin.airport.aero --withPublicSuffix

### 1.20230913.3
  * fix re.NOFLAGS, it is not compatible with 3.9, it appears in 3.11

## 1.20230917.1
  * prepare work on pylint
  * switch to logging: all verbose is currently log.debug(); to show set LOGLEVEL=DEBUG before calling, see Makefile: make test
  * experimental: add extractServers: bool default False; when true we will try to extract the "redirect info chain" on rcf1036/whois and jwhois for linux/darwin
  * add missing option to query(), test in production environment done

## 1.20231102.1
  * fix from kazet for .pl tld.

## 1.20231115.1
 New tld's and removal of a few tlds no longer supported at iana

 * abb, bw, bn, crown, crs, fj (does not work), gp (does not work), weir, realtor, post, mw, pf (a strange one), iq (gives timout), mm, int, hm (does not work)


## 1.20240129.1

add various second level .uk for which i can create tests; comments in the tld_regexpr.py; a few have no example or whois server to test with `2024-01-23`
add switch not to ignore leading www in the domain request

---

## 1.20250220.2

- fix tld: global, it moved to a new organisation
- fix some obsolete domains
- fix all derived from amsterdam to use their own _server:

## 1.20250929.1
- fix coop
- remove a few unasighed domains (iana)

---

## 1.20260106.1
- fix co.il and add il tld
- cleanup some obsolete tld's

## 1.20260326.1
- fix 'be' and 'pl' ; thanks Misiu Tomasz.
- add additional domains from iana.
- remove domains no longer in iana.
- Makefile: switch to ruff instead of black and pylama.


## v2 (rdap first)

## 2.20260709.1

- first version 2 release
- switch to minimal version 3.10
- update gitgub-action lint (mypy) to use `setup-python@v6` and `checkout@v6`
- start working on v2 with rdap first

## 2.20260805.1

- add dependencies to the pyproject.toml file

## 2.20260805.2
-  create a separate Issues text and rephrase the memory issue after better testing from [Misiu](https://github.com/Misiu)

## 2.20260806.1
- test auto publish on tag push

## 2.20260806.2
- test again

## 2.20260806.3
- in 2 the pipy publish worded but the release already exists so one more time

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
