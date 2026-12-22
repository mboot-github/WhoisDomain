import logging
import re

log = logging.getLogger(__name__)


IGNORESTRINGS: list[str] = [
    "<data not disclosed>",
    "Contact Privacy Inc. Customer",
    "Data Protected",
    "DATA REDACTED",  # rdap (e.g. cloudflare.net)
    "Domain Privacy Trustee SA",
    "Domains By Proxy, LLC",
    "Data Privacy Protected",
    "Domain Privacy Service FBO Registrant",
    "Domain Privacy Service FBO Registrant.",  # may be removed
    "Domain Privacy Trustee",
    "Domain Protection Services",
    "hidden",
    "Identity Protect Limited",
    "Identity Protection Service",
    "Jewella Privacy LLC Privacy ID#",
    "MyPrivacy.net",
    "NameBrightPrivacy.com",  # this may also suppress domain info
    "NO FORMAT!",
    "None",
    "Not Disclosed",
    "Not shown, please visit www.dnsbelgium.be for webbased whois.",
    "Personal data, can not be publicly disclosed",  # whois.flexireg.net (com.ru, spb.ru)
    "[PRIVATE]",
    "Privacy Protection",  # generic, all Whosis Privacy Protection can be removed
    "PrivacyGuardian.org llc",
    "Privacy service provided by Withheld for Privacy ehf",
    "REDACTED FOR PRIVACY",
    "REDACTED REGISTRANT",  # rdap registrant_name (e.g. google.com)
    "Redacted for ",  # generic , the next 3 can be removed
    "Redacted for GDPR privacy",
    "Redacted for Privacy",
    "Redacted for Privacy Purposes",
    "Statutory Masking Enabled",
    "See PrivacyGuardian.org",
    "Super domains privacy",
    "Whois Privacy",  # generic, the next 5 can be removed
    "Whois Privacy Protection Foundation",
    "Whois Privacy Protection Service",
    "Whois Privacy Protection Service by VALUE-DOMAIN",
    "Whois Privacy Protection Service by onamae.com",
    "Whois Privacy Service",
    "Whoisprotection.cc",
    "Withheld for Privacy Purposes",
]


def IgnoreStrings() -> list[str]:
    return IGNORESTRINGS


def IgnoreStringsAdd(aString: str) -> None:
    if aString and isinstance(aString, str) and len(aString) > 0:
        IGNORESTRINGS.append(aString)


def _ignorePattern(item: str) -> str:
    # a word at the start or end of the item must be a whole word: "hidden" does not match "hidden-valley.com"
    # or "ns.hidden.net" (dots and dashes count as part of a name)
    start = r"(?<![\w.-])" if re.match(r"\w", item) else ""
    end = r"(?![\w.-])" if re.search(r"\w$", item) else ""
    return start + re.escape(item) + end


def isIgnoredValue(value: str) -> bool:
    """
    Check if a value is a privacy / redaction placeholder ("REDACTED FOR PRIVACY", "Data Protected", ...).

    Used for whois lines (the part after the first ":") and rdap field values. Case-sensitive.

    Returns:
        True if the value carries no real data

    """
    return any(re.search(_ignorePattern(item), value) for item in IgnoreStrings())
