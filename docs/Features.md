# Features

 * Domain lookups only (no ip ranges, no AS numbers), for Python >= 3.11.
 * rdap first (via whodap, https), the `whois` cli of the operating system as fallback; or only one of them
   (`rdapOnly`, `whoisOnly`).
 * Parsed result as a `Domain` object: registrar, registrant, statuses, name servers, emails, dnssec, dates.
 * All dates as naive `datetime` in UTC; a date in an unknown format becomes `None` (or an exception with
   `strictDates=True`).
 * More than 1600 tld and second level domains with their own whois server and parse rules
   (`validTlds()`, `whoisdomain -S`); new IANA tld are checked with the analyzer in `analizer/`.
 * Internationalized domain names are converted to punycode (IDNA2008).
 * Exceptions for: unsupported tld, quota exceeded, private registries, whois cli failures and timeouts,
   invalid domain names (all derive from `WhoisExceptionError`).
 * Optional cache: in memory, a file, dbm or Redis (`pip install whoisdomain[redis]`); or your own.
 * Redacted fields hidden by default (`withRedacted=True` shows them).
 * Optional: raw whois text in the result, cleanup of the whois answer, a custom whois command (`cmd`),
   a fixed whois server (`server`), parsing a partial answer after a timeout.
 * rdap behind TLS-inspecting proxies: `useTruststore=True` uses the OS trust store.
 * Typed (`mypy --strict` clean, `py.typed`).
 * Command line tool `whoisdomain`, with json output (`-j`): see [whoisdomain-cli](whoisdomain-cli.md).
 * Docker image `mbootgithub/whoisdomain`: see [Docker](Docker.md).
