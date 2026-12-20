# whoisdomain command line

The package installs the command `whoisdomain`.

    pip install whoisdomain
    whoisdomain -d google.com

By default a lookup uses rdap (https) first and falls back to the whois cli of the operating system;
`--rdapOnly` and `--whoisOnly` choose one. The whois fallback needs the `whois` command installed
(Debian/Ubuntu: `sudo apt install whois`, Fedora: `sudo dnf install whois`, macOS: `brew install whois`).

## Example

    whoisdomain -d google.com

    test domain: <<<<<<<<<< google.com >>>>>>>>>>>>>>>>>>>>
    name               'google.com'
    tld                'com'
    registrar          'Markmonitor Inc.'
    registrar_iana_id  '292'
    registrar_country  'US'
    registrant         ''
    registrant_country 'US'
    status             'client update prohibited'
    abuse_contact      'https://corp.markmonitor.com/domain/ui/abuse-report'
    admin              ''
    statuses           ['client update prohibited', 'client transfer prohibited', 'client delete prohibited', 'server update prohibited', 'server transfer prohibited', 'server delete prohibited']
    emails             []
    name_servers       ['ns1.google.com', 'ns2.google.com', 'ns3.google.com', 'ns4.google.com']
    dnssec             False
    updated_date       2024-08-02 02:17:33
    expiration_date    2028-09-13 07:00:00
    creation_date      1997-09-15 07:00:00
    _rdap_             {...}
    __lookup__         'rdap'

`_rdap_` is shortened here: it holds all fields the rdap answer had, as received.
The registrant is redacted by the registry: placeholders like `REDACTED FOR PRIVACY` are shown as `''`
(`--withRedacted` shows them).
`__lookup__` tells which source answered: `rdap` or `whois`. Dates are naive datetimes in UTC.

## Json

    whoisdomain -j -d google.com | jq -r .expiration_date
    2028-09-13 07:00:00

One json object per domain; dates as strings.

## Options

The output of `whoisdomain -h`:

    usage: whoisdomain [-h] [-V] [-S] [-a] [-r REGEX] [-t] [-T] [-f FILE] [-D DIR] [-d DOMAIN] [-v]
                       [-j] [-I] [-p] [-R] [-C FILE] [--rdapOnly | --whoisOnly] [--useTruststore]
                       [--withRedacted] [--withPublicSuffix] [--extractServers] [--stripHttpStatus]
                       [--withNoIgnoreWww]

    Whois and rdap lookup of domain names.

    options:
      -h, --help            show this help message and exit
      -V, --Version         print the build version string and exit
      -S, --SupportedTld    print all known top level domains and exit
      -a, --all             test all existing tld currently supported and exit
      -r, --reg REGEX       like --all, but only the tld matching the regex
      -t, --test            like --all, but only the tld that have a test domain (_test) and only that
                            domain
      -T, --Testing         print the test domains (_test) of all tld and exit
      -f, --file FILE       test all domains in the file (one domain per line; # comments and empty
                            lines are skipped, anything after the domain is ignored); repeatable;
                            exits after processing all the files
      -D, --Directory DIR   like -f for every file ending in .txt in the directory; repeatable; exits
                            after processing all the dirs
      -d, --domain DOMAIN   only analyze the given domain; repeatable
      -v, --verbose         verbose output, on stderr only
      -j, --json            print each result as json
      -I, --IgnoreReturncode
                            parse the whois answer even if the whois cli exits with an error code
      -p, --print           also print the raw output of the cli whois
      -R, --Ruleset         dump the ruleset for the tld of each -d (a tld or a domain) and exit; exit
                            1 if a tld is not supported
      -C, --Cleanup FILE    run the cleanup of whois.query on the file, print it and exit
      --rdapOnly            only use rdap (https); default: rdap first, whois as fallback
      --whoisOnly           only use the whois cli
      --useTruststore       rdap: verify certificates with the OS trust store (truststore), for TLS-
                            inspecting proxies whose CA fails the strict checks of Python >= 3.13
      --withRedacted        also show fields the registry marks as redacted
      --withPublicSuffix    add the field public_suffix (from the library 'tld', e.g.
                            www.dublin.airport.aero -> airport.aero)
      --extractServers      whois: run the whois cli with --verbose and add the field servers (the
                            whois servers queried)
      --stripHttpStatus     remove the http(s)://icann.org/epp# part from the status values
      --withNoIgnoreWww     do not strip a leading www. from the domain

    examples:
        # two domains, verbose (on stderr)
        whoisdomain -v -d meta.org -d meta.com

        # one domain as json, only the expiration date
        whoisdomain -j -d google.com | jq -r .expiration_date

        # all supported tld
        whoisdomain -a

        # the domains in a file, ignore whois cli exit codes
        whoisdomain -I -f domains.txt

        # all *.txt files in a directory
        whoisdomain -D lists/

Long options can be abbreviated to a unique prefix (`--Vers`).

Exit codes: 0 done (also when a domain lookup failed: failures are listed at the end), 1 no option given,
2 unknown option, an argument without an option, or `--rdapOnly` with `--whoisOnly`,
101 the file or directory of -f / -D / -C does not exist.
