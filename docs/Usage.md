# Usage

## Requirements

  * Python >= 3.11, `pip install whoisdomain` (installs whodap and tld).
  * Optional: the `whois` cli of your operating system, used when rdap has no answer (or with `whoisOnly=True`):
      * Debian / Ubuntu: `sudo apt install whois`
      * Fedora / CentOS / Rocky: `sudo dnf install whois`
      * macOS: `brew install whois` (the built-in whois shows every redirect step, which parses badly)
  * Optional: `pip install whoisdomain[redis]` for the Redis cache.

## Python

    >>> import whoisdomain as whois
    >>> d = whois.query("google.com")
    >>> d.registrar
    'Markmonitor Inc.'
    >>> d.expiration_date
    datetime.datetime(2028, 9, 13, 7, 0)
    >>> d.name_servers
    ['ns1.google.com', 'ns2.google.com', 'ns3.google.com', 'ns4.google.com']
    >>> d.__dict__["__lookup__"]
    'rdap'

`query()` returns a `Domain`, or `None` when the answer says the domain is not registered (or has no data).
Fields: name, tld, registrar, registrar_iana_id, registrar_country, registrant, registrant_country,
status, statuses, abuse_contact, admin, emails, name_servers, dnssec,
creation_date, expiration_date, updated_date (naive datetimes in UTC, `None` when unknown),
`_rdap_` (all fields of the rdap answer) and `__lookup__` (`rdap` or `whois`).

## Options

Options are keyword arguments of `query()`, or fields of a `ParameterContext`
(all of them are documented in [parameterContext.py](../whoisdomain/context/parameterContext.py)):

    >>> d = whois.query("google.com", whoisOnly=True, timeout=10)

    >>> pc = whois.ParameterContext(rdapOnly=True, useTruststore=True)
    >>> d = whois.query("google.com", pc=pc)

Often used:

  * `rdapOnly`, `whoisOnly`: use only one source (default: rdap first, whois as fallback)
  * `timeout` (seconds, default 30), `slow_down` (seconds to wait before a whois query)
  * `cache_file`, `cache_age` (seconds, default 48 h): cache answers in a file
  * `ignore_returncode`: parse the whois answer even if the whois cli exits with an error code
  * `include_raw_whois_text`: add the raw whois text to the result
  * `withRedacted`: also show fields the registry marks as redacted
  * `useTruststore`: rdap with the OS trust store (TLS-inspecting proxies, Python >= 3.13)
  * `strictDates`: raise `UnknownDateFormatError` on a date in an unknown format (default: that date becomes `None`)

## Exceptions

All derive from `WhoisExceptionError`; the main ones:

  * `WhoisInvalidDomainError`: the domain name is not valid

  * `UnknownTldError`: the tld is not supported
  * `WhoisCommandFailedError`: the whois cli failed (not found, error code, or the server refused / reset the
    connection without an answer: "whois server did not answer (...)")
  * `WhoisQuotaExceededError`: the whois server refuses because of too many queries
  * `WhoisPrivateRegistryError`: the registry gives no public data
  * `WhoisCommandTimeoutError`: the whois cli took longer than `timeout`
  * `FailedParsingWhoisOutputError`, `UnknownDateFormatError`

## Supported tld

    >>> "com" in whois.validTlds()
    True

From the command line: `whoisdomain -S`. See also [whoisdomain-cli](whoisdomain-cli.md).
