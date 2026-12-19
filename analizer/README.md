# README

run make

1. first run `analizeIanaTld.py` to build the sqlite db from the iana web data
1. then run `investigateTld.py` to process the difference between the database and the ZZ dict

## Notes

- `make` creates the virtualenv `vtmp/` with the lowest installed Python >= 3.11 (vtmp/ is not in git).
- The database stores plain values and real NULL. A database made by an older version
  (values in quotes, NULL as the text 'NULL') is still read correctly; to rebuild: `rm IanaDb.sqlite; make IanaDb.sqlite`.
- The IANA pages are cached for `CacheTime` (`.iana_cache/`, `.psl_cache/`; `make clean` removes them).
- TLD data comes from the IANA json export https://data.iana.org/TLD/v1/tlds.json (one download instead of
  scraping every TLD page); the list of active TLDs is cross-checked with https://data.iana.org/TLD/tlds-alpha-by-domain.txt.
  Only the whois server names are looked up in DNS, to see whether they exist.
- Names are checked with the library itself (`whoisdomain.idnDomain`, IDNA2008), so suggestions are only
  printed for the punycode name: the library converts every unicode lookup to punycode.
- https is verified with the OS trust store (`osTrust.py`, truststore): behind a TLS-inspecting proxy with a non
  RFC 5280 strict CA, Python >= 3.13 with certifi refuses the IANA certificate.
- `investigateTld.py` also reports `_privateRegistry` entries for which IANA now names a whois server, ZZ `_server`
  names that do not resolve, and differences between the ZZ `_reserved` entries and the IANA special-use registry
  (`specialUse.py`).
