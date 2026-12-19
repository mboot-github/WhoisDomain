import logging

log = logging.getLogger(__name__)


class WhoisExceptionError(Exception):
    # make all other exeptions based on a generic exception
    pass


class UnknownTldError(WhoisExceptionError):
    pass


class FailedParsingWhoisOutputError(WhoisExceptionError):
    pass


class WhoisQuotaExceededError(WhoisExceptionError):
    pass


class UnknownDateFormatError(WhoisExceptionError):
    pass


class WhoisCommandFailedError(WhoisExceptionError):
    pass


class WhoisPrivateRegistryError(WhoisExceptionError):
    # also known as restricted : see comments at the bottom in tld_regexpr.py
    # almost no info is returned or there is no cli whois server at all:
    # see: https://www.iana.org/domains/root/db/<tld>.html
    pass


class WhoisReservedDomainError(WhoisExceptionError):
    # an IANA special-use domain name (RFC 6761 and later, e.g. .test, .local, .onion, home.arpa):
    # no whois or rdap data exists; the message names the RFC. See the end of tld_regexpr.py
    pass


class WhoisCommandTimeoutError(WhoisExceptionError):
    pass


class WhoisInvalidDomainError(WhoisExceptionError):
    # the domain name cannot be converted to its ASCII (punycode) form, see idnDomain.py
    pass
