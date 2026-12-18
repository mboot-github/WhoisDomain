# README

run make

1. first run `analizeIanaTld.py` to build the sqlite db from the iana web data
1. then run `investigateTld.py` to process the difference between the database and the ZZ dict

## Notes

- `make` creates the virtualenv `vtmp/` with the lowest installed Python >= 3.11 (vtmp/ is not in git).
- The database stores plain values and real NULL. A database made by an older version
  (values in quotes, NULL as the text 'NULL') is still read correctly; to rebuild: `rm IanaDb.sqlite; make IanaDb.sqlite`.
- The IANA pages are cached for `CacheTime` (`.iana_cache/`, `.psl_cache/`; `make clean` removes them).
- The crawler understands the old and the 2026 layout of the IANA root zone pages.
  `RegistrationUrl` holds the IANA "Website" on the new pages.
- Names are checked with the library itself (`whoisdomain.idnDomain`, IDNA2008), so suggestions are only
  printed for the punycode name: the library converts every unicode lookup to punycode.
- Behind a TLS-inspecting proxy with a non RFC 5280 strict CA, Python >= 3.13 refuses the IANA certificate.
