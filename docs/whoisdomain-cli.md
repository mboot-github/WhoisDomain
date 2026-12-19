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

    whoisdomain
        [ -h | --help ]
            print this text and exit
    
        [ -V | --Version ]
            print the build version string
            and exit
    
        [ -S | --SupportedTld ]
            print all known top level domains
            and exit
    
        [ -a | --all ]
            test all existing tld currently supported
            and exit
    
        [ -r <regex> | --reg <regex> ]
            like --all, but only the tld matching the regex
    
        [ -t | --test ]
            like --all, but only the tld that have a test domain (_test) and only that domain
    
        [ -T | --Testing ]
            print the test domains (_test) of all tld and exit
    
        [ -f <filename> | --file <filename> ]
            use the named file to test all domains (one domain per line)
            lines starting with # or empty lines are skipped, anything after the domain is ignored
            the option can be repeated to specify more then one file
            exits after processing all the files
    
        [ -D <directory> | --Directory <directory> ]
            use the named directory, and use all files ending in .txt as files containing domains
            files are processed as in the -f option so comments and empty lines are skipped
            the option can be repeated to specify more then one directory
            exits after processing all the dirs
    
        [ -d <domain> | --domain <domain> ]
            only analyze the given domains
            the option can be repeated to specify more domain's
    
        [ -v | --verbose ]
            set verbose to True,
            verbose output will be printed on stderr only
    
        [ -j | --json ]
            print each result as json
    
        [ -I | --IgnoreReturncode ]
            parse the whois answer even if the whois cli exits with an error code
    
        [ -p | --print ]
            also print text containing the raw output of the cli whois
    
        [ -R | --Ruleset ]
            dump the ruleset for the requested tld and exit
            should be combined with -d to specify tld's
    
        [ -C <file> | --Cleanup <file> ]
            read the input file specified and run the same cleanup as in whois.query,
            then exit
    
        [ --rdapOnly | --whoisOnly ]
            only use rdap (https) or only use the whois cli; default: rdap first, whois as fallback
    
        [ --useTruststore ]
            rdap: verify certificates with the OS trust store (truststore),
            for TLS-inspecting proxies whose CA fails the strict checks of Python >= 3.13
    
        [ --withRedacted ]
            also show fields the registry marks as redacted
    
        [ --withPublicSuffix ]
            add the field public_suffix (from the library 'tld', e.g. www.dublin.airport.aero -> airport.aero)
    
        [ --extractServers ]
            whois: run the whois cli with --verbose and add the field servers (the whois servers queried)
    
        [ --stripHttpStatus ]
            remove the http(s)://icann.org/epp# part from the status values
    
        [ --withNoIgnoreWww ]
            do not strip a leading www. from the domain
    
        # two domains, verbose (on stderr)
        example: whoisdomain -v -d meta.org -d meta.com
    
        # one domain as json, only the expiration date
        example: whoisdomain -j -d google.com | jq -r .expiration_date
    
        # all supported tld
        example: whoisdomain -a
    
        # the domains in a file, ignore whois cli exit codes
        example: whoisdomain -I -f domains.txt
    
        # all *.txt files in a directory
        example: whoisdomain -D lists/
    

Exit codes: 0 done (also when a domain lookup failed: failures are listed at the end), 1 no option given,
2 unknown option, 101 the file or directory of -f / -D / -C does not exist.
