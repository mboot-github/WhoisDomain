# pylint: disable=C0302
# line length = 160

import logging
from typing import Any

from .finders import (
    R,
    findFromToAndLookFor,
    findFromToAndLookForWithFindFirst,
    findInSplitedLookForHavingFindFirst,
    newLineSplit,
)

log = logging.getLogger(__name__)


# 2023-09-03 mboot, all _items are inherited, confirmed
# only _<domains> as meta domains do net end up in the database

# ======================================
# Interesting for future enhancements:
# https://github.com/rfc1036/whois/blob/next/tld_serv_list
# https://github.com/rfc1036/whois/blob/next/new_gtlds_list
# seems the most up to date and maintained


def xStr(
    what: str,
    times: int = 1,
    *,
    firstMandatory: bool = True,
) -> str:
    # =================================================================
    # Often we want to repeat regex patterns,
    #   ( typically with nameservers or status fields )
    #   that becomes unreadable very fast.
    # Allow for a simplification that expands on usage and
    #   allow forcing the first to be mandatory as default,
    #   but overridable when needed

    if times < 1:
        return ""

    if firstMandatory and what[-1] == "?":
        return what[:-1] + (what * (times - 1))

    return what * times


# =================================================================
# The database
# When we finally apply the regexes we use IGNORE CASE allways on all matches

ZZ: dict[str, Any] = {}

# ======================================
# meta registrars start with _ are only used a s a common toll to define others
# NOTE: _server is not inherited down stream, currently

# ZZ["_privateReg"] = {"_privateRegistry": True}

ZZ["_teleinfo"] = {"extend": "com", "_server": "whois.teleinfo.cn"}  # updated all downstream

ZZ["_uniregistry"] = {"extend": "com", "_server": "whois.uniregistry.net"}  # updated all downstream

# S29: whois.donuts.co answers "TLD is not supported" for all its tlds (2026-12-20); they are private (rdap only).
# Kept for external dicts (mergeExternalDictWithRegex) and the 3 tlds that moved to whois.nic.<tld>.
ZZ["_donuts"] = {
    "extend": "com",
    "_server": "whois.donuts.co",
    "registrant": R(r"Registrant Organization:\s?(.+)"),
    "status": R(r"Domain Status:\s?(.+)"),
}

ZZ["_centralnic"] = {
    "extend": "com",
    "_server": "whois.centralnic.com",
    "domain_name": R(r"Domain Name:\s?(.+)"),
    "registrar": R(r"Registrar:\s*(.+)"),
    "creation_date": R(r"Creation Date:\s?(.+)"),
    "expiration_date": R(r"Registry Expiry Date:\s?(.+)"),
    "updated_date": R(r"Updated Date:\s?(.+)"),
    "status": R(r"Domain Status:\s?(.+)"),
}

ZZ["_gtldKnet"] = {
    "extend": "com",
    "_server": "whois.gtld.knet.cn",
    "admin": R(r"Admin\s*Name:\s+(.+)"),
    "_test": None,
}

# ======================================
# start of regular entries, simple domains are at the end

# a field value: on the same line, or on the next line if that line is indented; never an empty field's neighbour
_VALUE = r"(?:[ \t]*|[ \t]*\n[ \t]+)(\S[^\n]*)"

ZZ["com"] = {
    # _VALUE: the value is on the same line, or on the next line when that one is indented (.nl "Registrar:\n   Name").
    #   An empty field ("Name Server:" after the trailing space was cleaned) must not take the next "Label:" line.
    "domain_name": R(r"Domain Name[ \t]*:" + _VALUE),
    "registrar": R(r"Registrar:" + _VALUE),
    "registrant": R(r"Registrant\s*Organi(?:s|z)ation:([^\n]*)"),
    "registrant_country": R(r"Registrant Country:" + _VALUE),
    "creation_date": R(r"Creation Date:[ \t]*([^\n]*)"),
    "expiration_date": R(r"(?:Expiry|Expiration) Date:[ \t]*([^\n]*)"),
    "updated_date": R(r"Updated Date:[\t ]*([^\n]*)"),
    "name_servers": R(r"Name Server:" + _VALUE),
    "status": R(r"Status:" + _VALUE),
    "emails": R(r"([\w\.-]+@[\w\.-]+\.[\w]{2,4})"),
    "_test": "google.com",
}

ZZ["uk"] = {
    "extend": "com",
    "_server": "whois.nic.uk",
    "registrant": R(r"Registrant:\n\s*(.+)"),
    "creation_date": R(r"Registered on:\s*(.+)"),
    "expiration_date": R(r"Expiry date:\s*(.+)"),
    "updated_date": R(r"Last updated:\s*(.+)"),
    "name_servers": R(r"Name servers:{}\n\n".format(xStr(r"(?:\n[ \t]+(\S+).*)?", 10))),  # capture up to 10
    "status": R(r"Registration status:\n\s*(.+)"),
}

ZZ["ac.uk"] = {
    "extend": "uk",
    "_server": "whois.nic.ac.uk",
    "domain_name": R(r"Domain:\n([^\n]*)"),
    "owner": R(r"Domain Owner:\n\s?(.+)"),
    "registrar": R(r"Registered By:\n\s?(.+)"),
    "registrant": R(r"Registrant Contact:\n([^\n]*)"),
    "name_servers": R(r"Servers:{}\n\n".format(xStr(r"(?:\n[ \t]+(\S+).*)?", 10))),
    "expiration_date": R(r"Renewal date:\n\s*(.+)"),
    "updated_date": R(r"Entry updated:\n\s*(.+)"),
    "creation_date": R(r"Entry created:\n\s?(.+)"),
    "_test": "imperial.ac.uk",
}

ZZ["co.uk"] = {
    "extend": "uk",
    "_server": "whois.nic.uk",
    "domain_name": R(r"Domain name:\s+(.+)"),
    "owner": R(r"Domain Owner:\s+(.+)"),
    "registrar": R(r"Registrar:\s+(.+)"),
    "registrant": R(r"Registrant:\n\s+(.+)"),
    "status": R(r"Registration status:\s*(.+)"),
    "creation_date": R(r"Registered on:(.+)"),
    "expiration_date": R(r"Expiry date:(.+)"),
    "updated_date": R(r"Last updated:(.+)"),
    "_test": "livedns.co.uk",
}

ZZ["mc"] = {
    "_server": "whois.nic.mc",
    "extend": "com",
    "_test": "nic.mc",
    "domain_name": R(r"Domain\s+:\s+(.+)"),
    "status": R(r"Status\s+:\s*(.+)"),
    "owner": R(r"Owner-c\s+:\s+(.+)"),
    "registrar": R(r"Registrar\s+:\s+(.+)"),
    "creation_date": R(r"Created\s+:(.+)"),
    "expiration_date": R(r"Expires on\s+:(.+)"),
    "updated_date": R(r"Last update\s+:(.+)"),
    "name_servers": R(r"nserver\s+:\s*(.+)"),
}


ZZ["gov.uk"] = {
    "extend": "ac.uk",
    "_server": "whois.gov.uk",
    "_test": "service.gov.uk",
}

ZZ["org.uk"] = {
    "extend": "co.uk",
    "_test": "greenpeace.org.uk",
}

ZZ["me.uk"] = {
    "extend": "co.uk",
    "_server": "whois.nic.uk",
    "_test": "xxx.me.uk",
}

ZZ["net.uk"] = {
    "extend": "co.uk",
    "_server": "whois.nic.uk",
    "_test": "nic.net.uk",  # is actually a expired record it seems
}

# nhs.uk: may not have a whois server example is scot.nhs.uk or digital.nhs.uk
# plc.uk: no example to test with
# police.uk: no example to test; may not actually have a public whois server

# Armenia

ZZ["am"] = {
    "domain_name": R(r"Domain name:\s+(.+)"),
    "_server": "whois.amnic.net",
    "status": R(r"Status:\s(.+)"),
    "registrar": R(r"Registrar:\s+(.+)"),
    "registrant": R(r"Registrant:\s+(.+)"),
    "registrant_country": R(r"Registrant:\n.+\n.+\n.+\n\s+(.+)"),
    "creation_date": R(r"Registered:\s+(.+)"),
    "expiration_date": R(r"Expires:\s+(.+)"),
    "updated_date": R(r"Last modified:\s+(.+)"),
    "name_servers": R(r"DNS servers.*:\n{}".format(xStr(r"(?:\s+(\S+)\n)?", 4))),
    "_test": "amnic.net",
}

# Amsterdam
ZZ["amsterdam"] = {
    "extend": "com",
    "_server": "whois.nic.amsterdam",
    "domain_name": R(r"Domain Name:\s?(.+)"),
    "registrar": R(r"Registrar:\s*(.+)"),
    "creation_date": R(r"Creation Date:\s?(.+)"),
    "expiration_date": R(r"Registry Expiry Date:\s?(.+)"),
    "updated_date": R(r"Updated Date:\s?(.+)"),
    "status": R(r"Domain Status:\s?(.+)"),
    "_test": "nic.amsterdam",
}

# Argentina
ZZ["ar"] = {
    "extend": "com",
    "_server": "whois.nic.ar",
    "domain_name": R(r"domain\s*:\s?(.+)"),
    "registrar": R(r"registrar:\s?(.+)"),
    "creation_date": R(r"registered:\s?(.+)"),
    "expiration_date": R(r"expire:\s?(.+)"),
    "updated_date": R(r"changed\s*:\s?(.+)"),
    "name_servers": R(r"nserver:\s*(.+)\s*"),
    "_test": "nic.ar",
}

# Austria
ZZ["at"] = {
    "extend": "com",
    "_server": "whois.nic.at",
    "domain_name": R(r"domain:\s?(.+)"),
    "updated_date": R(r"changed:\s?(.+)"),
    "name_servers": R(r"nserver:\s*(.+)"),
    "registrar": R(r"registrar:\s?(.+)"),
    "registrant": findInSplitedLookForHavingFindFirst(
        findFirst=r"registrant:\s?(.+)",
        lookForStr=r"nic-hdl:\s*{}\n",
        extract=r"organization:\s*([^\n]*)\n",
    ),
    "registrant_country": findInSplitedLookForHavingFindFirst(
        findFirst=r"registrant:\s?(.+)",
        lookForStr=r"nic-hdl:\s*{}\n",
        extract=r"country:\s*([^\n]*)\n",
    ),
    "_test": "nic.at",
    "_split": newLineSplit(),
}

ZZ["ax"] = {
    "extend": "com",
    "_server": "whois.ax",
    "domain_name": R(r"domain\.+:\s*(\S+)"),
    "registrar": R(r"registrar\.+:\s*(.+)"),
    "creation_date": R(r"created\.+:\s*(\S+)"),
    "expiration_date": R(r"expires\.+:\s*(\S+)"),
    "updated_date": R(r"modified\.+:\s?(\S+)"),
    "name_servers": R(r"nserver\.+:\s*(\S+)"),
    "status": R(r"status\.+:\s*(\S+)"),
    "registrant": R(r"Holder\s+name\.+:\s*(.+)\r?\n"),  # not always present see meta.ax and google.ax
    "registrant_country": R(r"country\.+:\s*(.+)\r?\n"),  # not always present see meta.ax and google.ax
}

ZZ["bank"] = {
    "extend": "com",
    "domain_name": R(r"Domain Name:\s?(.+)"),
    "registrar": R(r"Registrar:\s*(.+)"),
    "creation_date": R(r"Creation Date:\s?(.+)"),
    "expiration_date": R(r"Registry Expiry Date:\s?(.+)"),
    "updated_date": R(r"Updated Date:\s?(.+)"),
}

ZZ["be"] = {
    "extend": "com",
    "_server": "whois.dns.be",
    "domain_name": R(r"\nDomain:\s*(.+)"),
    "registrar": R(r"Registrar:\s*\n\s+Name:\s*(.+)"),
    "creation_date": R(r"Registered:\s*(.+)\n"),
    "expiration_date": None,
    "updated_date": None,
    "status": R(r"Status:\s*(.+)"),
    "name_servers": R(r"Nameservers:(?:\n[ \t]+(\S+))?(?:\n[ \t]+(\S+))?(?:\n[ \t]+(\S+))?(?:\n[ \t]+(\S+))?\n"),
    "_test": "google.be",
}

ZZ["biz"] = {
    "extend": "com",
    "registrar": R(r"Registrar:\s?(.+)"),
    "registrant": R(r"Registrant Organization:\s?(.+)"),
    "creation_date": R(r"Creation Date:\s?(.+)"),
    "expiration_date": R(r"Registry Expiry Date:\s?(.+)"),
    "updated_date": R(r"Updated Date:\s?(.+)"),
    "status": None,
}

ZZ["br"] = {
    "extend": "com",
    "_server": "whois.registro.br",
    "domain_name": R(r"domain:\s?(.+)"),
    "registrar": R("nic.br"),
    "registrant": None,
    "owner": R(r"owner:\s?(.+)"),
    "creation_date": R(r"created:\s?(.+)"),
    "expiration_date": R(r"expires:\s?(.+)"),
    "updated_date": R(r"changed:\s?(.+)"),
    "name_servers": R(r"nserver:\s*(.+)"),
    "status": R(r"status:\s?(.+)"),
    "_test": "registro.br",
}

ZZ["by"] = {
    "extend": "com",
    "domain_name": R(r"Domain Name:\s*(.+)"),
    "registrar": R(r"Registrar:\s*(.+)"),
    "registrant": R(r"Org:\s*(.+)"),
    "registrant_country": R(r"Country:\s*(.+)"),
    "creation_date": R(r"Creation Date:\s*(.+)"),
    "expiration_date": R(r"Expiration Date:\s*(.+)"),
    "updated_date": R(r"Updated Date:\s*(.+)"),
    "name_servers": R(r"Name Server:\s+(\S+)\n"),
}

# Brittany (French Territory)
ZZ["bzh"] = {
    "extend": "fr",
    "_server": "whois.nic.bzh",
    "domain_name": R(r"Domain Name:\s*(.+)"),
    "registrar": R(r"Registrar:\s*(.+)"),
    "registrant": R(r"Registrant Organization:\s*(.+)"),
    "registrant_country": R(r"Registrant Country:\s*(.*)"),
    "creation_date": R(r"Creation Date:\s*(.*)"),
    "expiration_date": R(r"Registry Expiry Date:\s*(.*)"),
    "updated_date": R(r"Updated Date:\s*(.*)"),
    "name_servers": R(r"Name Server:\s*(.*)"),
    "status": R(r"Domain Status:\s*(.*)"),
    "_test": "pik.bzh",
}

ZZ["cc"] = {
    "extend": "com",
    "domain_name": R(r"Domain Name:\s?(.+)"),
    "registrar": R(r"Registrar:\s*(.+)"),
    "creation_date": R(r"Creation Date:\s?(.+)"),
    "expiration_date": R(r"Registry Expiry Date:\s?(.+)"),
    "updated_date": R(r"Updated Date:\s?(.+)"),
    "status": R(r"Status:\s?(.+)"),
}

ZZ["cl"] = {
    "extend": "com",
    "registrar": R("nic.cl"),
    "creation_date": R(r"Creation Date:\s?(.+)"),
    "expiration_date": R(r"Expiration Date:\s?(.+)"),
    "name_servers": R(r"Name Server:\s*(.+)\s*"),
}

ZZ["cn"] = {
    "extend": "com",
    "registrar": R(r"Sponsoring Registrar:\s?(.+)"),
    "registrant": R(r"Registrant:\s?(.+)"),
    "creation_date": R(r"Registration Time:\s?(.+)"),
    "expiration_date": R(r"Expiration Time:\s?(.+)"),
}

ZZ["com.tr"] = {
    "extend": "com",
    "_server": "whois.trabis.gov.tr",
    "domain_name": R(r"\*\* Domain Name:\s?(.+)"),
    "registrar": R(r"Organization Name\s+:\s?(.+)"),
    "registrant": R(r"\*\* Registrant:\s+?(.+)"),
    "registrant_country": None,
    "creation_date": R(r"Created on\.+:\s?(.+)."),
    "expiration_date": R(r"Expires on\.+:\s?(.+)."),  # note the trailing . on both dates fields
    "updated_date": None,
    "name_servers": R(r"\*\* Domain Servers:\n(?:(\S+).*\n)?(?:(\S+).*\n)?(?:(\S+).*\n)?(?:(\S+).*\n)?"),  # allow for ip addresses after the name server
    "status": None,
    "_test": "google.com.tr",
}

ZZ["co.il"] = {
    "extend": "com",
    "_server": "whois.isoc.org.il",
    "_test": "ynet.co.il",
    "domain_name": R(r"domain:\s*(.+)"),
    "registrar": R(r"registrar name:\s*(.+)"),
    "registrant": None,
    "registrant_country": None,
    "creation_date": None,
    "expiration_date": R(r"validity:\s*(.+)"),
    "updated_date": None,
    "name_servers": R(r"nserver:\s*(.+)"),
    "status": R(r"status:\s*(.+)"),
}
ZZ["il"] = {
    "extend": "co.il",
}

ZZ["co.cz"] = {"extend": "cz"}
ZZ["cz"] = {
    "extend": "com",
    "domain_name": R(r"domain:\s?(.+)"),
    "registrar": R(r"registrar:\s?(.+)"),
    "registrant_country": None,
    "creation_date": R(r"registered:\s?(.+)"),
    "expiration_date": R(r"expire:\s?(.+)"),
    "updated_date": R(r"changed:\s?(.+)"),
    "name_servers": R(r"nserver:\s+(\S+)"),
    "status": R(r"status:\s*(.+)"),
    "registrant": findInSplitedLookForHavingFindFirst(
        findFirst=r"registrant:\s?(.+)",
        lookForStr=r"contact:\s*{}\n",
        extract=r"org:\s*([^\n]*)\n",
    ),
    "_split": newLineSplit(),
}

ZZ["de"] = {
    "extend": "com",
    "domain_name": R(r"\ndomain:\s*(.+)"),
    "updated_date": R(r"\nChanged:\s?(.+)"),
    "name_servers": R(r"Nserver:\s*(.+)"),
}

# Denmark
ZZ["dk"] = {
    "domain_name": R(r"Domain:\s?(.+)"),
    "registrar": None,
    "registrant": R(r"Registrant\s*Handle:\s*\w*\s*Name:\s?(.+)"),
    "registrant_country": R(r"Country:\s?(.+)"),
    "creation_date": R(r"Registered:\s?(.+)"),
    "expiration_date": R(r"Expires:\s?(.+)"),
    "updated_date": None,
    "name_servers": R(r"Hostname:\s*(.+)\s*"),
    "status": R(r"Status:\s?(.+)"),
    "emails": None,
}

ZZ["edu"] = {
    "extend": "com",
    "registrant": R(r"Registrant:\s*(.+)"),
    "creation_date": R(r"Domain record activated:\s?(.+)"),
    "updated_date": R(r"Domain record last updated:\s?(.+)"),
    "expiration_date": R(r"Domain expires:\s?(.+)"),
    "name_servers": R(r"Name Servers:\s?{}".format(xStr(r"(?:\t(.+)\n)?", 10))),
    "_test": "rutgers.edu",
}

# estonian
ZZ["ee"] = {
    "extend": "com",
    "domain_name": R(r"Domain:\nname:\s+(.+\.ee)\n"),
    "registrar": R(r"Registrar:\nname:\s+(.+)\n"),
    "registrant": R(r"Registrant:\nname:\s+(.+)\n"),
    "registrant_country": R(r"Registrant:(?:\n+.+\n*)*country:\s+(.+)\n"),
    "creation_date": R(r"Domain:(?:\n+.+\n*)*registered:\s+(.+)\n"),
    "expiration_date": R(r"Domain:(?:\n+.+\n*)*expire:\s+(.+)\n"),
    "updated_date": R(r"Domain:(?:\n+.+\n*)*changed:\s+(.+)\n"),
    "name_servers": R(r"nserver:\s*(.+)"),
    "status": R(r"Domain:(?:\n+.+\n*)*status:\s+(.+)\n"),
}

ZZ["eu"] = {
    "extend": "com",
    "_server": "whois.eu",
    "registrar": R(r"Name:\s?(.+)"),
    "domain_name": R(r"\nDomain:\s*(.+)"),
    "name_servers": R(r"Name servers:\n(?:\s+(\S+)\n)(?:\s+(\S+)\n)?(?:\s+(\S+)\n)?(?:\s+(\S+)\n)?(?:\s+(\S+)\n)?(?:\s+(\S+)\n)\n?"),
}

ZZ["fi"] = {
    "domain_name": R(r"domain\.+:\s?(.+)"),
    "registrar": R(r"registrar\.+:\s?(.+)"),
    "creation_date": R(r"created\.+:\s?(.+)"),
    "expiration_date": R(r"expires\.+:\s?(.+)"),
    "updated_date": R(r"modified\.+:\s?(.+)"),
    "name_servers": R(r"nserver\.+:\s*(.+)"),
    "status": R(r"status\.+:\s?(.+)"),
    "registrant": R(r"Holder\s*\n\s*name\.*:\s*([^\n]*)\n"),
    "registrant_country": R(r"\ncountry\.*:\s*([^\n]*)\n"),
}

ZZ["fr"] = {
    "extend": "com",
    "domain_name": R(r"domain:\s?(.+)"),
    "registrar": R(r"registrar:\s*(.+)"),
    "creation_date": R(r"created:\s?(.+)"),
    "expiration_date": R(r"Expiry Date:\s?(.+)"),
    "updated_date": R(r"last-update:\s?(.+)"),
    "name_servers": R(r"nserver:\s*(.+)"),
    "status": R(r"status:\s?(.+)"),
    "_test": "sfr.fr",
    "registrant": findFromToAndLookForWithFindFirst(
        findFirst=r"holder-c:\s*([^\n]*)\n",
        fromStr=r"nic-hdl:\s*{}\n",
        toStr=r"\n\n",
        lookForStr=r"contact:\s*([^\n]*)\n",
    ),
    "registrant_country": findFromToAndLookForWithFindFirst(
        findFirst=r"holder-c:\s*([^\n]*)\n",
        fromStr=r"nic-hdl:\s*{}\n",
        toStr=r"\n\n",
        lookForStr=r"country:\s*([^\n]*)\n",
    ),
}

# Hong Kong
ZZ["hk"] = {
    "extend": "com",
    "_server": "whois.hkirc.hk",
    "domain_name": R(r"Domain Name:\s+(.+)"),
    "registrar": R(r"Registrar Name:\s?(.+)"),
    "registrant": R(r"Company English Name.*:\s?(.+)"),
    "registrant_country": None,
    "creation_date": R(r"Domain Name Commencement Date:\s?(.+)"),
    "expiration_date": R(r"Expiry Date:\s?(.+)"),
    "updated_date": None,
    #  name servers have trailing whitespace, lines are \n only
    "name_servers": R(r"Name Servers Information:\s*(?:(\S+)[ \t]*\n)(?:(\S+)[ \t]*\n)?(?:(\S+)[ \t]*\n)?(?:(\S+)[ \t]*\n)?"),
    "status": None,
    "_test": "hkirc.hk",
}

ZZ["id"] = {
    "extend": "com",
    "registrar": R(r"Sponsoring Registrar Organization:\s?(.+)"),
    "creation_date": R(r"Created On:\s?(.+)"),
    "expiration_date": R(r"Expiration Date:\s?(.+)"),
    "updated_date": R(r"Last Updated On:\s?(.+)$"),
}

ZZ["im"] = {
    "domain_name": R(r"Domain Name:\s+(.+)"),
    "status": None,
    "registrar": None,
    "registrant_country": None,
    "creation_date": None,
    "expiration_date": R(r"Expiry Date:\s?(.+)"),
    "updated_date": None,
    "name_servers": R(r"Name Server:(.+)"),
    "registrant": R(r"Domain Owners / Registrant\s*\n\s*Name:\s*([^\n]*)\n"),
}

ZZ["ir"] = {
    "_server": "whois.nic.ir",
    "domain_name": R(r"domain:\s?(.+)"),
    "registrar": R("nic.ir"),
    "registrant_country": None,
    "creation_date": None,
    "status": None,
    "expiration_date": R(r"expire-date:\s?(.+)"),
    "updated_date": R(r"last-updated:\s?(.+)"),
    "name_servers": R(r"nserver:\s*(.+)\s*"),
    "_test": "nic.ir",
}

ZZ["is"] = {
    "extend": "com",
    "_server": "whois.isnic.is",
    "domain_name": R(r"domain:\s?(.+)"),
    "registrar": None,
    "registrant_country": None,
    "creation_date": R(r"created:\s?(.+)"),
    "expiration_date": R(r"expires:\s?(.+)"),
    "updated_date": None,
    "name_servers": R(r"nserver:\s?(.+)"),
    "status": None,
    "registrant": findInSplitedLookForHavingFindFirst(
        findFirst=r"registrant:\s?(.+)",
        lookForStr=r"nic-hdl:\s*{}\n",
        extract=r"role:\s*([^\n]*)\n",
    ),
    "_split": newLineSplit(),
    "_test": "isnic.is",
}

ZZ["it"] = {
    "extend": "com",
    "domain_name": R(r"Domain:\s?(.+)"),
    "registrar": R(r"Registrar\s*Organization:\s*(.+)"),
    "registrant": R(r"Registrant\s*Organization:\s*(.+)"),
    "creation_date": R(r"Created:\s?(.+)"),
    "expiration_date": R(r"Expire Date:\s?(.+)"),
    "updated_date": R(r"Last Update:\s?(.+)"),
    "name_servers": R(r"Nameservers(?:\n\s+(\S+))?(?:\n\s+(\S+))?(?:\n\s+(\S+))?(?:\n\s+(\S+))?"),
    "status": R(r"Status:\s?(.+)"),
}

# The Japanese whois servers always return English
#  unless a Japanese locale is specified in the user's LANG environmental variable.
# See: https://www.computerhope.com/unix/uwhois.htm
# Additionally, whois qeuries can explicitly request english:
#   To suppress Japanese output, add'/e' at the end of command, e.g. 'whois -h whois.jprs.jp xxx/e'.
#
ZZ["jp"] = {
    "domain_name": R(r"\[Domain Name\]\s?(.+)"),
    "registrar": R(r"\[ (.+) database provides information on network administration. Its use is    \]"),
    "registrant": R(r"\[Registrant\]\s?(.+)"),
    "registrant_country": None,
    "creation_date": R(r"\[Created on\]\s?(.+)"),
    "expiration_date": R(r"\[Expires on\]\s?(.+)"),
    "updated_date": R(r"\[Last Updated\]\s?(.+)"),
    "name_servers": R(r"\[Name Server\]\s*(.+)"),
    "status": R(r"\[Status\]\s?(.+)"),
    "emails": R(r"([\w\.-]+@[\w\.-]+\.[\w]{2,4})"),
}

ZZ["co.jp"] = {
    "extend": "jp",
    "creation_date": R(r"\[Registered Date\]([^\n]*)\n"),  # possibly use Connected date
    "expiration_date": None,
    "updated_date": R(r"\[Last Update\]([^\n]*)\n"),
    "status": R(r"\[State\]\s?(.+)"),
}

ZZ["kg"] = {
    "domain_name": R(r"Domain\s+(\S+)"),
    "registrar": R(r"Billing\sContact:\n.*\n\s+Name:\s(.+)\n"),
    "registrant_country": None,
    "expiration_date": R(r"Record expires on:\s+(.+)"),
    "creation_date": R(r"Record created:\s+(.+)"),
    "updated_date": R(r"Record last updated on:\s+(.+)"),
    "name_servers": R(r"Name servers in the listed order:\n\n(?:(\S+)[ \t]*\S*\n)(?:(\S+)[ \t]*\S*\n)?(?:(\S+)[ \t]*\S*\n)?\n"),
    "status": R(r"Domain\s+\S+\s+\((\S+)\)"),
    "registrant": R(r"Administrative\sContact:\n.*\n\s+Name:\s(.+)\n"),
}

ZZ["kr"] = {
    "extend": "com",
    "_server": "whois.kr",
    "domain_name": R(r"Domain Name\s*:\s?(.+)"),
    "registrar": R(r"Authorized Agency\s*:\s*(.+)"),
    "registrant": R(r"Registrant\s*:\s*(.+)"),
    "creation_date": R(r"Registered Date\s*:\s?(.+)"),
    "expiration_date": R(r"Expiration Date\s*:\s?(.+)"),
    "updated_date": R(r"Last Updated Date\s*:\s?(.+)"),
    "status": R(r"status\s*:\s?(.+)"),
    "name_servers": R(r"Host Name\s+:\s+(\S+)\n"),
}

ZZ["kz"] = {
    "domain_name": R(r"Domain name\.+:\s(.+)"),
    "registrar": R(r"Current Registar:\s(.+)"),
    "registrant_country": R(r"Country\.+:\s?(.+)"),
    "expiration_date": None,
    "creation_date": R(r"Domain created:\s(.+)"),
    "updated_date": R(r"Last modified :\s(.+)"),
    "name_servers": R(r"ary server\.+:\s+(\S+)"),
    "status": R(r"Domain status :(?:\s+([^\n]+)\n)"),
    "registrant": R(r"Organization Using Domain Name\s*\n.*\n\s*Organization Name\.*:\s*([^\n]*)\n"),
}

ZZ["lt"] = {
    "extend": "com",
    "domain_name": R(r"Domain:\s?(.+)"),
    "creation_date": R(r"Registered:\s?(.+)"),
    "expiration_date": R(r"Expires:\s?(.+)"),
    "name_servers": R(r"Nameserver:\s*(.+)\s*"),
    "status": R(r"\nStatus:\s?(.+)"),
}

ZZ["lv"] = {
    "extend": "com",
    "_server": "whois.nic.lv",
    "domain_name": R(r"domain:\s*(.+)"),
    "creation_date": R(r"Registered:\s*(.+)\n"),  # actually there seem to be no dates
    "updated_date": R(r"Changed:\s*(.+)\n"),
    "expiration_date": R(r"paid-till:\s*(.+)"),
    "name_servers": R(r"nserver:\s*(.+)"),
    "status": R(r"Status:\s?(.+)"),
    "_test": "nic.lv",
}

ZZ["me"] = {
    "extend": "biz",
    "creation_date": R(r"Creation Date:\s?(.+)"),
    "expiration_date": R(r"Expiry Date:\s?(.+)"),
    "updated_date": None,  # some entries have no date string but not always
    "name_servers": R(r"Name Server:\s*(\S+)\r?\n"),
    "status": R(r"Domain Status:\s?(.+)"),
}

ZZ["ml"] = {
    "extend": "com",
    "domain_name": R(r"Domain name:\s*([^(i|\n)]+)"),
    "registrar": R(r"(?<=Owner contact:\s)[\s\S]*?Organization:(.*)"),
    "registrant_country": R(r"(?<=Owner contact:\s)[\s\S]*?Country:(.*)"),
    "registrant": R(r"(?<=Owner contact:\s)[\s\S]*?Name:(.*)"),
    "creation_date": R(r"Domain registered: *(.+)"),
    "expiration_date": R(r"Record will expire on: *(.+)"),
    "name_servers": R(r"Domain Nameservers:\s*(.+)\n\s*(.+)\n"),
}

ZZ["mx"] = {
    "domain_name": R(r"Domain Name:\s?(.+)"),
    "creation_date": R(r"Created On:\s?(.+)"),
    "expiration_date": R(r"Expiration Date:\s?(.+)"),
    "updated_date": R(r"Last Updated On:\s?(.+)"),
    "registrar": R(r"Registrar:\s?(.+)"),
    "name_servers": R(r"\sDNS:\s*(.+)"),
    "registrant_country": R(r"\n\s*Country:\s*([^\n]*)\n"),
    "status": None,
    "registrant": R(r"\nRegistrant:\s*\n\s*Name:\s([^\n]*)\n"),
}
ZZ["com.mx"] = {"extend": "mx"}

# New-Caledonia (French Territory)
ZZ["nc"] = {
    "extend": "fr",
    "domain_name": R(r"Domain\s*:\s(.+)"),
    "registrar": R(r"Registrar\s*:\s(.+)"),
    "registrant": R(r"Registrant name\s*:\s(.+)"),
    "registrant_country": None,
    "creation_date": R(r"Created on\s*:\s(.*)"),
    "expiration_date": R(r"Expires on\s*:\s(.*)"),
    "updated_date": R(r"Last updated on\s*:\s(.*)"),
    "name_servers": R(r"Domain server [0-9]{1,}\s*:\s(.*)"),
    "status": None,
}

ZZ["nl"] = {
    "extend": "com",
    "expiration_date": None,
    "registrant_country": None,
    "domain_name": R(r"Domain name:\s?(.+)"),
    "name_servers": R(r"Domain nameservers.*:\n{}".format(xStr(r"(?:\s+(\S+)\n)?", 10))),
    "reseller": R(r"Reseller:\s?(.+)"),
    "abuse_contact": R(r"Abuse Contact:\s?(.+)"),
    "_test": "google.nl",
    "_slowdown": 5,
}

# Norway
ZZ["no"] = {
    "domain_name": R(r"Domain Name\.+:\s?(.+)"),
    "registrar": R(r"Registrar Handle\.+:\s?(.+)"),
    "registrant": None,
    "registrant_country": None,
    "creation_date": R(r"Created:\s?(.+)"),
    "expiration_date": None,
    "updated_date": R(r"Last Updated:\s?(.+)"),
    "name_servers": R(r"Name Server Handle\.+:\s*(.+)\s*"),
    "status": None,
    "emails": None,
}

ZZ["nyc"] = {
    "extend": "com",
    "domain_name": R(r"Domain Name:\s?(.+)"),
    "registrar": R(r"Registrar:\s*(.+)"),
    "creation_date": R(r"Creation Date:\s?(.+)"),
    "expiration_date": R(r"Registry Expiry Date:\s?(.+)"),
    "updated_date": R(r"Updated Date:\s?(.+)"),
    "status": R(r"Status:\s?(.+)"),
}

ZZ["nz"] = {
    "domain_name": R(r"domain_name:\s?(.+)"),
    "registrar": R(r"registrar_name:\s?(.+)"),
    "registrant": R(r"registrant_contact_name:\s?(.+)"),
    "registrant_country": None,
    "creation_date": R(r"domain_dateregistered:\s?(.+)"),
    "expiration_date": R(r"domain_datebilleduntil:\s?(.+)"),
    "updated_date": R(r"domain_datelastmodified:\s?(.+)"),
    "name_servers": R(r"ns_name_[0-9]{2}:\s?(.+)"),
    "status": R(r"query_status:\s?(.+)"),
    "emails": R(r"([\w\.-]+@[\w\.-]+\.[\w]{2,4})"),
}

ZZ["co.nz"] = {"extend": "com"}

ZZ["org"] = {
    "extend": "com",
    "expiration_date": R(r"\nRegistry Expiry Date:\s?(.+)"),
    "updated_date": R(r"\nLast Updated On:\s?(.+)"),
    "name_servers": R(r"Name Server:\s?(.+)\s*"),
}

ZZ["pharmacy"] = {
    "extend": "com",
    "domain_name": R(r"Domain Name:\s?(.+)"),
    "registrar": R(r"Registrar:\s*(.+)"),
    "creation_date": R(r"Creation Date:\s?(.+)"),
    "expiration_date": R(r"Registry Expiry Date:\s?(.+)"),
    "updated_date": R(r"Updated Date:\s?(.+)"),
    "status": R(r"status:\s?(.+)"),
}

ZZ["pl"] = {
    "extend": "com",
    "_server": "whois.dns.pl",
    "domain_name": R(r"DOMAIN NAME:\s*(.+)"),
    "registrar": R(r"\nREGISTRAR:\s*(.+)\n"),
    "creation_date": R(r"\ncreated:\s*(.+)\n"),
    "updated_date": R(r"\nlast modified:\s*(.+)\n"),
    # "expiration_date": R(r"\noption expiration date:\s*(.+)\n"),
    # If no "option expiration date:" is present, use "renewal date:", but only
    # if it's not followed by "option expiration date:". google.pl is the test case here
    "expiration_date": R(r"(?:\noption expiration date:|renewal date:(?!(?:.|\n)*\noption expiration date:))\s*(.+)\n"),
    "name_servers": R(r"nameservers:{}".format(xStr(r"(?:\s+(\S+)[^\n]*\n)?", 4))),
    "status": R(r"\nStatus:\n\s*(.+)"),
    "_test": "google.pl",
}

ZZ["pt"] = {
    "_server": "whois.dns.pt",
    "extend": "com",
    "domain_name": R(r"Domain:\s?(.+)"),
    "registrar": None,
    "creation_date": R(r"Creation Date:\s?(.+)"),
    "expiration_date": R(r"Expiration Date:\s?(.+)"),
    "updated_date": None,
    "name_servers": R(r"Name Server:{}".format(xStr(r"(?:\s*(\S+)[^\n]*\n)?", 2))),
    "status": R(r"Domain Status:\s?(.+)"),
    "_test": None,  # portugal never answeres, timout is all we get
}

ZZ["pw"] = {
    "extend": "com",
    "domain_name": R(r"Domain Name:\s?(.+)"),
    "registrar": R(r"Registrar:\s*(.+)"),
    "creation_date": R(r"Creation Date:\s?(.+)"),
    "expiration_date": R(r"Registry Expiry Date:\s?(.+)"),
    "updated_date": R(r"Updated Date:\s?(.+)"),
    "status": R(r"Status:\s?(.+)"),
}

ZZ["ru"] = {
    "extend": "com",
    "_server": "whois.tcinet.ru",
    "domain_name": R(r"domain:\s*(.+)"),
    "creation_date": R(r"created:\s*(.+)"),
    "expiration_date": R(r"paid-till:\s*(.+)"),
    "name_servers": R(r"nserver:\s*(.+)"),
    "status": R(r"state:\s*(.+)"),
    "_test": "tcinet.ru",
}

ZZ["sa"] = {
    "extend": "com",
    "domain_name": R(r"Domain Name:\s*(.+\.sa)\s"),
    "registrant": R(r"Registrant:\n*(.+)\n"),
    "name_servers": R(r"Name Servers:\s*(.+)\s*(.+)?"),
    "registrant_country": None,
    "registrar": None,
    "creation_date": None,
    "expiration_date": None,
    "updated_date": None,
    "status": None,
    "emails": None,
}

ZZ["sh"] = {
    "extend": "com",
    "registrant": R(r"\nRegistrant Organization:\s?(.+)"),
    "expiration_date": R(r"\nRegistry Expiry Date:\s*(.+)"),
    "status": R(r"\nDomain Status:\s?(.+)"),
}

ZZ["se"] = {
    "domain_name": R(r"domain:\s?(.+)"),
    "registrar": R(r"registrar:\s?(.+)"),
    "registrant_country": None,
    "creation_date": R(r"created:\s+(\d{4}-\d{2}-\d{2})"),
    "expiration_date": R(r"expires:\s+(\d{4}-\d{2}-\d{2})"),
    "updated_date": R(r"modified:\s+(\d{4}-\d{2}-\d{2})"),
    "name_servers": R(r"nserver:\s*(.+)"),
    "status": R(r"status:\s?(.+)"),
    "registrant": R(r"holder:\s*([^\n]*)\n"),
}

# Singapore - Commercial sub-domain
ZZ["com.sg"] = {
    "domain_name": R(r"Domain Name:\s?(.+)"),
    "registrar": R(r"Registrar:\s?(.+)"),
    "registrant": R(r"Registrant:\r?\n\r?\n\s*Name:\s*(.+)\r?\n"),
    "registrant_country": None,
    "creation_date": R(r"Creation Date:\s?(.+)"),
    "expiration_date": R(r"Expiration Date:\s?(.+)"),
    "updated_date": R(r"Modified Date:\s?(.+)"),
    "name_servers": R(r"Name Servers:(?:\s+(\S+))(?:\s+(\S+))?(?:\s+(\S+))?(?:\s+([\.\w]+)\s+)?"),
    "status": R(r"Domain Status:\s*(.*)\r?\n"),
    "emails": R(r"[\w\.-]+@[\w\.-]+\.[\w]{2,4}"),
}

# Slovakia
ZZ["sk"] = {
    "extend": "com",
    "_server": "whois.sk-nic.sk",
    "domain_name": R(r"Domain:\s?(.+)"),
    "creation_date": R(r"Created:\s?(.+)"),
    "expiration_date": R(r"Valid Until:\s?(.+)"),
    "updated_date": R(r"Updated:\s?(.+)"),
    "name_servers": R(r"Nameserver:\s*(\S+)"),
    "_test": "sk-nic.sk",
    # look for Organiztion but in the proper section
    "registrant": findFromToAndLookFor(
        fromStr=r"Domain registrant:",
        toStr=r"\n\n",
        lookForStr=r"Organization:\s*([^\n]*)\n",
    ),
    # Country Code:
    "registrant_country": findFromToAndLookFor(
        fromStr=r"Domain registrant:",
        toStr=r"\n\n",
        lookForStr=r"Country Code:\s*([^\n]*)\n",
    ),
    "registrar": findFromToAndLookFor(
        fromStr=r"\nRegistrar:",
        toStr=r"\n\n",
        lookForStr=r"Organization:\s*([^\n]*)\n",
    ),
}

ZZ["tel"] = {
    "extend": "com",
    "domain_name": R(r"Domain Name:\s?(.+)"),
    "registrar": R(r"Registrar:\s*(.+)"),
    "creation_date": R(r"Creation Date:\s?(.+)"),
    "expiration_date": R(r"\nRegistry Expiry Date:\s?(.+)"),
    "updated_date": R(r"Updated Date:\s?(.+)"),
    "status": R(r"Status:\s?(.+)"),
}

# Thailand - Commercial sub-domain
ZZ["co.th"] = {
    "_server": "whois.thnic.co.th",
    "extend": "com",
    "registrant": R(r"Domain Holder Organization:\s?(.+)"),
    "registrant_country": R(r"Domain Holder Country:\s?(.+)"),
    "creation_date": R(r"Created date:\s?(.+)"),
    "expiration_date": R(r"Exp date:\s?(.+)"),
    "updated_date": R(r"Updated date:\s?(.+)"),
    "_test": "thnic.co.th",
}

ZZ["tn"] = {
    "extend": "com",
    "domain_name": R(r"Domain name\.+:(.+)\s*"),
    "registrar": R(r"Registrar\.+:(.+)\s*"),
    "registrant": R(r"Owner Contact\n+Name\.+:\s?(.+)"),
    "registrant_country": R(r"Owner Contact\n(?:.+\n)+Country\.+:\s(.+)"),
    "creation_date": R(r"Creation date\.+:\s?(.+)"),
    "expiration_date": None,
    "updated_date": None,
    "name_servers": R(r"DNS servers\n{}".format(xStr(r"(?:Name\.+:\s*(\S+)\n)?", 4))),
    "status": R(r"Domain status\.+:(.+)"),
}

ZZ["tv"] = {
    "extend": "com",
    "_server": "whois.nic.tv",
    "domain_name": R(r"Domain Name:\s?(.+)"),
    "registrar": R(r"Registrar:\s*(.+)"),
    "creation_date": R(r"Creation Date:\s?(.+)"),
    "expiration_date": R(r"Registry Expiry Date:\s?(.+)"),
    "updated_date": R(r"Updated Date:\s?(.+)"),
    "status": R(r"Status:\s?(.+)"),
    "_test": "nic.tv",
}

ZZ["tz"] = {
    "domain_name": R(r"\ndomain:\s*(.+)"),
    "registrar": R(r"\nregistrar:\s?(.+)"),
    "registrant": R(r"\nregistrant:\s*(.+)"),
    "registrant_country": None,
    "creation_date": R(r"\ncreated:\s*(.+)"),
    "expiration_date": R(r"expire:\s?(.+)"),
    "updated_date": R(r"\nchanged:\s*(.+)"),
    "status": None,
    "name_servers": R(r"\nnserver:\s*(.+)"),
}

ZZ["ua"] = {
    "extend": "com",
    "domain_name": R(r"\ndomain:\s*(.+)"),
    "registrar": R(r"\nregistrar:\s*(.+)"),
    "registrant_country": R(r"\ncountry:\s*(.+)"),
    "creation_date": R(r"\ncreated:\s+(.+)"),
    "expiration_date": R(r"\nexpires:\s*(.+)"),
    "updated_date": R(r"\nmodified:\s*(.+)"),
    "name_servers": R(r"\nnserver:\s*(.+)"),
    "status": R(r"\nstatus:\s*(.+)"),
}

ZZ["uz"] = {
    "extend": "com",
    "domain_name": R(r"Domain Name:\s?(.+)"),
    "registrar": R(r"Registrar:\s*(.+)"),
    "creation_date": R(r"Creation Date:\s?(.+)"),
    "expiration_date": R(r"Expiration Date:\s?(.+)"),
    "updated_date": R(r"Updated Date:\s?(.+)"),
    "status": R(r"Status:\s?(.+)"),
    "name_servers": R(r"Domain servers in listed order:{}\n\n".format(xStr(r"(?:\n\s+(\S+))?", 4))),
    # sometimes 'not.defined is returned as a nameserver (e.g. google.uz)
}

ZZ["wiki"] = {
    "extend": "com",
    "domain_name": R(r"Domain Name:\s?(.+)"),
    "registrar": R(r"Registrar:\s*(.+)"),
    "creation_date": R(r"Creation Date:\s?(.+)"),
    "expiration_date": R(r"Registry Expiry Date:\s?(.+)"),
    "updated_date": R(r"Updated Date:\s?(.+)"),
    "status": R(r"Status:\s?(.+)"),
}

ZZ["work"] = {
    "extend": "com",
    "_server": "whois.nic.work",
    "domain_name": R(r"Domain Name:\s?(.+)"),
    "registrar": R(r"Registrar:\s*(.+)"),
    "creation_date": R(r"Creation Date:\s?(.+)"),
    "expiration_date": R(r"Registry Expiry Date:\s?(.+)"),
    "updated_date": R(r"Updated Date:\s?(.+)"),
    "_test": "nic.work",
}

ZZ["ac"] = {
    "domain_name": R(r"Domain Name:\s+(.+)"),
    "registrar": R(r"Registrar:\s+(.+)"),
    "status": R(r"Domain Status:\s(.+)"),
    "name_servers": R(r"Name Server:\s+(\S+)"),
    "registrant_country": R(r"Registrant Country:\s*(.*)\r?\n"),
    "updated_date": R(r"Updated Date:\s+(.+)"),
    "creation_date": R(r"Creation Date:\s+(.+)"),
    "expiration_date": R(r"Registry Expiry Date:\s+(.+)"),
    "registrant": R(r"Registrant Organization:\s*([^\n]*)\n"),
}

ZZ["ae"] = {
    "extend": "ar",
    "_server": "whois.aeda.net.ae",
    "domain_name": R(r"Domain Name:\s+(.+)"),
    "registrar": R(r"Registrar Name:\s+(.+)"),
    "status": R(r"Status:\s(.+)"),
    "name_servers": R(r"Name Server:\s+(\S+)"),
    "registrant_country": None,
    "creation_date": None,
    "expiration_date": None,
    "updated_date": None,
    "_test": "net.ae",
}

ZZ["bg"] = {
    "_server": "whois.register.bg",
    "domain_name": R(r"DOMAIN\s+NAME:\s+(.+)"),
    "status": R(r"registration\s+status:\s(.+)"),
    "name_servers": R(r"NAME SERVER INFORMATION:\n{}".format(xStr(r"(?:(.+)\n)?", 4))),
    "creation_date": None,
    "expiration_date": None,
    "updated_date": None,
    "registrar": None,
    "registrant_country": None,
    "_test": "register.bg",
}

ZZ["bj"] = {
    "_server": "whois.nic.bj",
    "extend": "com",
    "domain_name": R(r"Domain Name:\s?(.+)"),
    "registrar": R(r"Registrar:\s*(.+)"),
    "creation_date": R(r"Creation Date:\s?(.+)"),
    "expiration_date": R(r"Registry Expiry Date:\s?(.+)"),
    "updated_date": R(r"Updated Date:\s?(.+)"),
    "status": R(r"Status:\s?(.+)"),
    "name_servers": R(r"Name Server:\s+(\S+)\n"),
    "_test": "nic.bj",
}

ZZ["cf"] = {
    "extend": "com",
    # Freenom-style answer: "Domain name:" with the name on the next line
    "domain_name": R(r"Domain name:\s+([^\s]+)"),
    "name_servers": R(r"Domain Nameservers:\n(?:(.+)\n)(?:(.+)\n)?(?:(.+)\n)?(?:(.+)\n)?"),
    "registrar": R(r"Record maintained by:\s+(.+)"),
    "creation_date": R(r"Domain registered:\s?(.+)"),
    "expiration_date": R(r"Record will expire:\s?(.+)"),
    "updated_date": None,
    "registrant_country": None,
    # very restrictive, after a few queries it will refuse with try again later
    "_slowdown": 5,
}


ZZ["ro"] = {
    "domain_name": R(r"\s+Domain name:\s+(.+)"),
    "registrar": R(r"\s+Registrar:\s+(.+)"),
    "creation_date": R(r"\s+Registered On:\s+(.+)"),
    "expiration_date": R(r"\s+Expires On:\s+(.+)"),
    "status": R(r"\s+Domain Status:\s(.+)"),
    "name_servers": R(r"\s+NameServer:\s+(.+)"),
    "registrant_country": None,
    "updated_date": None,
}

ZZ["rs"] = {
    "domain_name": R(r"Domain name:\s+(.+)"),
    "registrar": R(r"Registrar:\s+(.+)"),
    "status": R(r"Domain status:\s(.+)"),
    "creation_date": R(r"Registration date:\s+(.+)"),
    "expiration_date": R(r"Expiration date:\s+(.+)"),
    "updated_date": R(r"Modification date:\s+(.+)"),
    "name_servers": R(r"DNS:\s+(.+)"),
    "registrant_country": None,
    "registrant": R(r"Registrant:\s*([^\n]*)\n"),
}

# Singapore
ZZ["sg"] = {
    "_server": "whois.sgnic.sg",
    "registrar": R(r"Registrar:\s+(.+)"),
    "domain_name": R(r"\s+Domain name:\s+(.+)"),
    "creation_date": R(r"\s+Creation Date:\s+(.+)"),
    "expiration_date": R(r"\s+Expiration Date:\s+(.+)"),
    "updated_date": R(r"\s+Modified Date:\s+(.+)"),
    "status": R(r"\s+Domain Status:\s(.+)"),
    "registrant_country": None,
    "name_servers": R(r"Name Servers:{}".format(xStr(r"(?:\n[ \t]+(\S+)[^\n]*)?", 4))),
    # make sure the dnssec is not matched
    "_test": "sgnic.sg",
}

ZZ["tw"] = {
    "_server": "whois.twnic.net.tw",
    "domain_name": R(r"Domain Name:\s+(.+)"),
    "creation_date": R(r"\s+Record created on\s+(.+)"),
    "expiration_date": R(r"\s+Record expires on\s+(.+)"),
    "status": R(r"\s+Domain Status:\s+(.+)"),
    "registrar": R(r"Registration\s+Service\s+Provider:\s+(.+)"),
    "updated_date": None,
    "registrant_country": None,
    "name_servers": R(r"Domain servers in listed order:{}".format(xStr(r"(?:\s+(\S+)[ \t]*\r?\n)?", 4))),
    "_test": "net.tw",
    "registrant": R(r"\n\s*Registrant:[\s\n]*([^\n]*)\n*"),
}

ZZ["ug"] = {
    "_server": "whois.co.ug",
    "domain_name": R(r"Domain name:\s+(.+)"),
    "creation_date": R(r"Registered On:\s+(.+)"),
    "expiration_date": R(r"Expires On:\s+(.+)"),
    "status": R(r"Status:\s+(.+)"),
    "name_servers": R(r"Nameserver:\s+(.+)"),
    "registrant_country": R(r"Registrant Country:\s+(.+)"),
    "updated_date": R(r"Renewed On:\s+(.+)"),
    "registrar": None,
    "registrant": R(r"Registrant Organization:\s*([^\n]*)\n"),
    "_test": "nic.co.ug",
}

ZZ["ws"] = {
    "domain_name": R(r"Domain Name:\s+(.+)"),
    "creation_date": R(r"Creation Date:\s+(.+)"),
    "expiration_date": R(r"Registrar Registration Expiration Date:\s+(.+)"),
    "updated_date": R(r"Updated Date:\s?(.+)"),
    "registrar": R(r"Registrar:\s+(.+)"),
    "status": R(r"Domain Status:\s(.+)"),
    "name_servers": R(r"Name Server:\s+(.+)"),
    "registrant_country": None,
    "_server": "whois.website.ws",
    "_test": "website.ws",
}

ZZ["re"] = {
    "domain_name": R(r"domain:\s+(.+)"),
    "status": R(r"status:\s+(.+)"),
    "registrar": R(r"registrar:\s+(.+)"),
    "name_servers": R(r"nserver:\s+(.+)"),
    "creation_date": R(r"created:\s+(.+)"),
    "expiration_date": R(r"Expiry Date:\s+(.+)"),
    "updated_date": R(r"last-update:\s+(.+)"),
    "registrant_country": None,
}

ZZ["bo"] = {
    "domain_name": R(r"\s*NOMBRE DE DOMINIO:\s+(.+)"),
    "registrant_country": R(r"País:\s+(.+)"),
    "creation_date": R(r"Fecha de activación:\s+(.+)"),
    "expiration_date": R(r"Fecha de corte:\s+(.+)"),
    "registrar": None,
    "status": None,
    "name_servers": None,  # bo has no nameservers, use host -t ns <domain>
    "updated_date": None,
    "registrant": R(r"CONTACTO ADMINISTRATIVO\nRazón social:\s*([^\n]*)\n"),
}

ZZ["hr"] = {
    "domain_name": R(r"Domain Name:\s+(.+)"),
    "name_servers": R(r"Name Server:\s+(.+)"),
    "creation_date": R(r"Creation Date:\s+(.+)"),
    "updated_date": R(r"Updated Date:\s+(.+)"),
    "status": None,
    "registrar": R(r"Registrar:\s*([^\n]*)\n"),
    "expiration_date": R(r"Registrar Registration Expiration Date:\s+(.+)"),
    "registrant_country": R(r"Registrant State/Province:\s*([^\n]*)\n"),
    "registrant": R(r"Registrant Name:\s*([^\n]*)\n"),
    "_test": "google.hr",
}

ZZ["gg"] = {
    "domain_name": R(r"Domain:\s*\n\s+(.+)"),
    "status": R(r"Domain Status:\s*\n\s+(.+)"),
    "registrar": R(r"Registrar:\s*\n\s+(.+)"),
    "name_servers": R(r"Name servers:(?:\n\s+(\S+))?(?:\n\s+(\S+))?(?:\n\s+(\S+))?(?:\n\s+(\S+))?\n"),
    "creation_date": R(r"Relevant dates:\s*\n\s+Registered on(.+)"),
    "expiration_date": None,
    "updated_date": None,
    "registrant_country": None,
    "registrant": R(r"\nregistrant:\s*\n\s*([^\n]*)\n"),
}

ZZ["sn"] = {
    "_server": "whois.nic.sn",
    "domain_name": R(r"Nom de domaine:\s+(.+)"),
    "status": R(r"Statut:\s+(.+)"),
    "registrar": R(r"Registrar:\s+(.+)"),
    "name_servers": R(r"Serveur de noms:\s*(.+)"),
    "creation_date": R(r"Date de création:\s+(.+)"),
    "expiration_date": R(r"Date d'expiration:\s+(.+)"),
    "updated_date": R(r"Dernière modification:\s+(.+)"),
    "_test": "nic.sn",
    "registrant": findFromToAndLookFor(
        fromStr=r"\n\[HOLDER\]",
        toStr=r"\n\n",
        lookForStr=r"Nom:\s*([^\n]*)\n",
    ),
    "registrant_country": findFromToAndLookFor(
        fromStr=r"\n\[HOLDER\]",
        toStr=r"\n\n",
        lookForStr=r"Pays:\s*([^\n]*)\n",
    ),
}


ZZ["st"] = {
    # .ST domains can now be registered with many different competing registrars. and hence different formats
    # >>> line appears quite early, valid info after would have been suppressed with the ^>>> cleanup rule: switched off
    "extend": "com",
    "registrant_country": R(r"registrant-country:\s+(\S+)"),
    "registrant": R(r"registrant-organi(?:s|z)ation:\s*(.+)\r?\n"),
    "expiration_date": R(r"Expiration\s+Date:\s?(.+)"),
}

ZZ["mk"] = {
    "_server": "whois.marnet.mk",
    "domain_name": R(r"domain:\s?(.+)"),
    "registrar": R(r"registrar:\s?(.+)"),
    "registrant_country": R(r"Registrant Country:\s?(.+)"),
    "creation_date": R(r"registered:\s?(.+)"),
    "expiration_date": R(r"expire:\s?(.+)"),
    "updated_date": R(r"changed:\s?(.+)"),
    "name_servers": R(r"nserver:\s*(.+)\s*"),
    "status": R(r"Status:\s?(.+)"),
    "emails": R(r"[\w\.-]+@[\w\.-]+\.[\w]{2,4}"),
    "_test": "marnet.mk",
    "registrant": findInSplitedLookForHavingFindFirst(
        findFirst=r"registrant:\s?(.+)",
        lookForStr=r"contact:\s*{}\n",
        extract=r"org:\s*([^\n]*)\n",
    ),
    "_split": newLineSplit(),
}

ZZ["si"] = {
    "_server": "whois.register.si",
    "domain_name": R(r"domain:\s?(.+)"),
    "registrar": R(r"registrar:\s?(.+)"),
    "registrant": R(r"registrant:\s?(.+)"),
    "registrant_country": R(r"Registrant Country:\s?(.+)"),
    "creation_date": R(r"created:\s?(.+)"),
    "expiration_date": R(r"expire:\s?(.+)"),
    "updated_date": R(r"changed:\s?(.+)"),
    "name_servers": R(r"nameserver:\s*(.+)\s*"),
    "status": R(r"Status:\s?(.+)"),
    "emails": R(r"[\w\.-]+@[\w\.-]+\.[\w]{2,4}"),
    "_test": "register.si",
}

ZZ["tc"] = {
    "extend": "com",
    "_server": "whois.nic.tc",
    "domain_name": R(r"Domain Name:\s?(.+)"),
    "registrar": R(r"Sponsoring Registrar:\s?(.+)"),
    "creation_date": R(r"Creation Date:\s?(.+)"),
    "expiration_date": R(r"Registry Expiry Date:\s?(.+)"),
    "name_servers": R(r"Name Server:\s*(.+)\s*"),
    "status": R(r"Domain Status:\s?(.+)"),
    "_test": "nic.tc",
}

ZZ["wf"] = {
    "extend": "com",
    "_server": "whois.nic.wf",
    "domain_name": R(r"domain:\s?(.+)"),
    "registrar": R(r"registrar:\s?(.+)"),
    "registrant": R(r"registrant:\s?(.+)"),
    "registrant_country": R(r"Registrant Country:\s?(.+)"),
    "creation_date": R(r"created:\s?(.+)"),
    "expiration_date": R(r"Expiry Date:\s?(.+)"),
    "updated_date": R(r"last-update:\s?(.+)"),
    "name_servers": R(r"nserver:\s*(.+)\s*"),
    "status": R(r"\nstatus:\s?(.+)"),
    "_test": "nic.wf",
}

ZZ["mo"] = {
    "extend": "com",
    "_server": "whois.monic.mo",
    "name_servers": R(r"Domain name servers:\s+-+\s+(\S+)\n(?:(\S+)\n)?(?:(\S+)\n)?(?:(\S+)\n)?"),
    "creation_date": R(r"Record created on (.+)"),
    "expiration_date": R(r"Record expires on (.+)"),
    "_test": "monic.mo",
}

ZZ["tm"] = {  # Turkmenistan
    "extend": "com",
    "domain_name": R(r"Domain\s*:\s*(.+)"),
    "expiration_date": R(r"Expiry\s*:\s*(\d+-\d+-\d+)"),
    "name_servers": R(r"NS\s+\d+\s+:\s*(\S+)"),
    "status": R(r"Status\s*:\s*(.+)"),
}

# venezuela
ZZ["ve"] = {
    "extend": "com",
    "_server": "whois.nic.ve",
    "domain_name": R(r"domain\s*:\s?(.+)"),
    "registrar": R(r"registrar:\s?(.+)"),
    "creation_date": R(r"created:\s?(.+)"),
    "expiration_date": R(r"expire:\s?(.+)"),
    "updated_date": R(r"changed\s*:\s?(.+)"),
    "name_servers": R(r"nserver:\s*(.+)\s*"),
    "_test": "nic.ve",
    "registrant": findInSplitedLookForHavingFindFirst(
        findFirst=r"registrant:\s?(.+)",
        lookForStr=r"contact:\s*{}\n",
        extract=r"org:\s*([^\n]*)\n",
    ),
    "_split": newLineSplit(),
}

ZZ["lu"] = {
    "extend": "com",
    "_server": "whois.dns.lu",
    "domain_name": R(r"domainname\s*:\s?(.+)"),
    "registrar": R(r"registrar-name:\s?(.+)"),
    "name_servers": R(r"nserver:\s*(.+)\s*"),
    "status": R(r"domaintype\s*:\s*(.+)"),
    "registrant_country": R(r"org-country\s*:\s?(.+)"),
    "_test": "dns.lu",
}

ZZ["sm"] = {
    "extend": "rs",
    "_server": "whois.nic.sm",
    "domain_name": R(r"Domain Name:\s+(.+)"),
    "status": R(r"Status:\s(.+)"),
    "name_servers": R(r"DNS Servers:\s+(.+)"),
    "_test": "nic.sm",
}


ZZ["md"] = {
    "extend": "com",
    "_server": "whois.nic.md",
    "domain_name": R(r"domain\s+name:\s?(.+)"),
    "status": R(r"domain\s+state:\s?(.+)"),
    "name_servers": R(r"Nameserver:(.+)"),
    "registrar": R(r"Registrar:\s?(.+)"),
    "creation_date": R(r"Registered\s+on:\s?(.+)"),
    "expiration_date": R(r"Expires\s+on:\s?(.+)"),
    "_test": "nic.md",
}

ZZ["tg"] = {
    "_server": "whois.nic.tg",
    "extend": "com",
    "_test": "nic.tg",
    "domain_name": R(r"domain:\.+\s?(.+)"),
    "registrar": R(r"registrar:\.+\s?(.+)"),
    "creation_date": R(r"Activation:\.+\s?(.+)"),
    "expiration_date": R(r"Expiration:\.+\s?(.+)"),
    "status": R(r"Status:\.+\s?(.+)"),
    "name_servers": R(r"Name Server \(DB\):\.+(.+)"),
}
ZZ["au"] = {
    "extend": "com",
    "registrar": R(r"Registrar Name:\s?(.+)"),
    "updated_date": R(r"Last Modified:([^\n]*)"),
    "registrant": r"Registrant:\s*([^\n]*)\n",
}

ZZ["pf"] = {
    "_server": "whois.registry.pf",
    "_test": "registry.pf",
    "status": R(r"Status\s*:(\S*)\n"),
    "creation_date": R(r"Created[^:]*:(\S*)\n"),
    "expiration_date": R(r"Expire[^:]*:(\S*)\n"),
    "updated_date": R(r"Last renewed[^:]*:(\S*)\n"),
    "name_servers": R(r"Name Server[^:]*:(\S*)\n"),
    "domain_name": R(r"Informations about\s*'([^']*)'\s*:"),
    "registrar": None,
    "registrant_country": None,
}

ZZ["download"] = {
    "extend": "amsterdam",
    "name_servers": R(r"Name Server:[ \t]+(\S+)"),
    "status": R(r"Domain Status:\s*([a-zA-z]+)"),
    "_server": "whois.nic.download",
}

ZZ["global"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.global gone, 2026-12

# ======================================
# ======================================
# ======================================

ZZ["aarp"] = {"_server": "whois.nic.aarp", "extend": "com", "_test": "nic.aarp"}
ZZ["abbott"] = {"_server": "whois.nic.abbott", "extend": "com", "_test": "nic.abbott"}
ZZ["abb"] = {"_server": "whois.nic.abb", "_test": "nic.abb", "extend": "com"}
ZZ["abbvie"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["abc"] = {"_server": "whois.nic.abc", "extend": "com", "_test": "nic.abc"}
ZZ["abogado"] = {"_server": "whois.nic.abogado", "extend": "com", "_test": "nic.abogado"}
ZZ["abudhabi"] = {"_server": "whois.nic.abudhabi", "extend": "com", "_test": "nic.abudhabi"}
ZZ["academy"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["accountant"] = {"extend": "com", "_server": "whois.nic.accountant", "_test": "nic.accountant"}
ZZ["accountants"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["ac.jp"] = {"extend": "co.jp", "_test": "icu.ac.jp"}
ZZ["ac.ke"] = {"extend": "ke"}
ZZ["aco"] = {"_privateRegistry": True}  # whois.nic.aco NXDOMAIN (also at iana), rdap only, 2026-12
ZZ["ac.rw"] = {"extend": "rw"}
ZZ["ac.th"] = {"extend": "co.th", "_test": "chula.ac.th"}
ZZ["actor"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["ad.jp"] = {"extend": "co.jp", "_test": "nic.ad.jp"}
ZZ["ads"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.ads gone, 2026-12
ZZ["adult"] = {"_server": "whois.nic.adult", "extend": "com", "_test": "nic.adult"}
ZZ["aeg"] = {"_server": "whois.nic.aeg", "extend": "com", "_test": "nic.aeg"}
ZZ["aero"] = {"extend": "ac", "_server": "whois.aero", "registrant_country": R(r"Registrant\s+Country:\s+(.+)")}
ZZ["af"] = {"extend": "ac"}
ZZ["afl"] = {"_server": "whois.nic.afl", "extend": "com", "_test": "nic.afl"}
ZZ["africa"] = {"extend": "com", "_server": "whois.nic.africa", "_test": "nic.africa"}
ZZ["agakhan"] = {"_server": "whois.nic.agakhan", "extend": "com", "_test": "nic.agakhan"}
ZZ["agency"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["ag"] = {"extend": "ac"}
ZZ["ai"] = {"extend": "com", "_server": "whois.nic.ai", "_test": "nic.ai"}
ZZ["airbus"] = {"_server": "whois.nic.airbus", "extend": "com", "_test": "nic.airbus"}
ZZ["airforce"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["airtel"] = {"_server": "whois.nic.airtel", "extend": "com", "_test": "nic.airtel"}
ZZ["akdn"] = {"_server": "whois.nic.akdn", "extend": "com", "_test": "nic.akdn"}
ZZ["alibaba"] = {"_server": "whois.nic.alibaba", "extend": "com", "_test": "nic.alibaba"}
ZZ["alipay"] = {"_server": "whois.nic.alipay", "extend": "com", "_test": "nic.alipay"}
ZZ["allfinanz"] = {"_server": "whois.nic.allfinanz", "extend": "com", "_test": "nic.allfinanz"}
ZZ["allstate"] = {"_server": "whois.nic.allstate", "extend": "com", "_test": "nic.allstate"}
ZZ["ally"] = {"_server": "whois.nic.ally", "extend": "com", "_test": "nic.ally"}
ZZ["alsace"] = {"_server": "whois.nic.alsace", "extend": "com", "_test": "nic.alsace"}
ZZ["alstom"] = {"_server": "whois.nic.alstom", "extend": "com", "_test": "nic.alstom"}
ZZ["amazon"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["americanfamily"] = {"_server": "whois.nic.americanfamily", "extend": "com", "_test": "nic.americanfamily"}
ZZ["amfam"] = {"_server": "whois.nic.amfam", "extend": "com", "_test": "nic.amfam"}
ZZ["android"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.android gone, 2026-12
ZZ["anquan"] = {"extend": "_teleinfo", "_server": "whois.teleinfo.cn"}
ZZ["anz"] = {"_server": "whois.nic.anz", "extend": "com", "_test": "nic.anz"}
ZZ["aol"] = {"_server": "whois.nic.aol", "extend": "com", "_test": "nic.aol"}
ZZ["apartments"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["app"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["apple"] = {"_privateRegistry": True}  # whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["aquarelle"] = {"_server": "whois.nic.aquarelle", "extend": "com", "_test": "nic.aquarelle"}
ZZ["arab"] = {"_server": "whois.nic.arab", "extend": "com", "_test": "nic.arab"}
ZZ["archi"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.archi gone, 2026-12
ZZ["army"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["arte"] = {"_server": "whois.nic.arte", "extend": "com", "_test": "nic.arte"}
ZZ["art"] = {"extend": "_centralnic", "_server": "whois.nic.art"}
ZZ["asda"] = {"_server": "whois.nic.asda", "extend": "com", "_test": "nic.asda"}
ZZ["as"] = {"extend": "gg"}
ZZ["asia"] = {"extend": "com"}
ZZ["associates"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["attorney"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["auction"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["audible"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["audio"] = {"extend": "_uniregistry", "_server": "whois.nic.audio", "_test": "nic.audio"}
ZZ["audi"] = {"_server": "whois.nic.audi", "extend": "com"}
ZZ["auspost"] = {"_server": "whois.nic.auspost", "extend": "com", "_test": "nic.auspost"}
ZZ["author"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["auto"] = {"extend": "_centralnic", "_server": "whois.nic.auto"}
ZZ["autos"] = {"extend": "_centralnic", "_server": "whois.nic.autos"}
ZZ["aw"] = {"extend": "nl", "name_servers": R(r"Domain nameservers.*:\n{}".format(xStr(r"(?:\s+(\S+)\n)?", 4)))}
ZZ["aws"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["baby"] = {"extend": "_centralnic", "_server": "whois.nic.baby"}
ZZ["baidu"] = {"_server": "whois.gtld.knet.cn", "extend": "com", "_test": "nic.baidu"}
ZZ["band"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["barcelona"] = {"_server": "whois.nic.barcelona", "extend": "com", "_test": "nic.barcelona"}
ZZ["barclaycard"] = {"_server": "whois.nic.barclaycard", "extend": "com", "_test": "nic.barclaycard"}
ZZ["barclays"] = {"_server": "whois.nic.barclays", "extend": "com", "_test": "nic.barclays"}
ZZ["barefoot"] = {"_server": "whois.nic.barefoot", "extend": "com", "_test": "nic.barefoot"}
ZZ["bar"] = {"extend": "_centralnic", "_server": "whois.nic.bar", "_test": "nic.bar"}
ZZ["bargains"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["basketball"] = {"_server": "whois.nic.basketball", "extend": "com", "_test": "nic.basketball"}
ZZ["bauhaus"] = {"_server": "whois.nic.bauhaus", "extend": "com", "_test": "nic.bauhaus"}
ZZ["bayern"] = {"_server": "whois.nic.bayern", "extend": "com", "_test": "nic.bayern"}
ZZ["bbc"] = {"_server": "whois.nic.bbc", "extend": "com", "_test": "nic.bbc"}
ZZ["bbt"] = {"_server": "whois.nic.bbt", "extend": "com", "_test": "nic.bbt"}
ZZ["bbva"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["bcg"] = {"_server": "whois.nic.bcg", "extend": "com", "_test": "nic.bcg"}
ZZ["bcn"] = {"_server": "whois.nic.bcn", "extend": "com", "_test": "nic.bcn"}
ZZ["beats"] = {"_server": "whois.nic.beats", "extend": "com"}
ZZ["beauty"] = {"extend": "_centralnic", "_server": "whois.nic.beauty"}
ZZ["beer"] = {"_server": "whois.nic.beer", "extend": "com", "_test": "nic.beer"}
ZZ["berlin"] = {"_server": "whois.nic.berlin", "extend": "com", "_test": "nic.berlin"}
ZZ["bestbuy"] = {"_server": "whois.nic.bestbuy", "extend": "com", "_test": "nic.bestbuy"}
ZZ["best"] = {"extend": "_centralnic", "_server": "whois.nic.best"}
ZZ["bet"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.bet gone, 2026-12
ZZ["bf"] = {"extend": "com", "_server": "whois.registre.bf", "registrant": R(r"Registrant Name:\s?(.+)"), "_test": "nic.bf"}
ZZ["bible"] = {"_server": "whois.nic.bible", "extend": "com", "_test": "nic.bible"}
ZZ["bid"] = {"extend": "ac", "_server": "whois.nic.bid", "_test": "nic.bid"}
ZZ["bike"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["bingo"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["bio"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.bio gone, 2026-12
ZZ["bi"] = {"_server": "whois1.nic.bi", "extend": "com"}
ZZ["blackfriday"] = {"extend": "_uniregistry", "_server": "whois.nic.blackfriday", "_test": "nic.blackfriday"}
ZZ["black"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.black gone, 2026-12
ZZ["blockbuster"] = {"_server": "whois.nic.blockbuster", "extend": "com", "_test": "nic.blockbuster"}
ZZ["blog"] = {"extend": "_centralnic", "_server": "whois.nic.blog", "_test": "nic.blog"}
ZZ["blue"] = {"extend": "com"}
ZZ["bms"] = {"_server": "whois.nic.bms", "extend": "com", "_test": "nic.bms"}
ZZ["bmw"] = {"_server": "whois.nic.bmw", "extend": "com", "_test": "nic.bmw"}
ZZ["bnpparibas"] = {"_server": "whois.nic.bnpparibas", "extend": "com", "_test": "group.bnpparibas"}
ZZ["bn"] = {"_server": "whois.bnnic.bn", "_test": "bnnic.bn", "extend": "com"}
ZZ["boats"] = {"extend": "_centralnic", "_server": "whois.nic.boats"}
ZZ["boehringer"] = {"_server": "whois.nic.boehringer", "extend": "com"}
ZZ["bofa"] = {"_server": "whois.nic.bofa", "extend": "com", "_test": "nic.bofa"}
ZZ["bom"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["bond"] = {"extend": "_centralnic", "_server": "whois.nic.bond"}
ZZ["book"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["boo"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["bosch"] = {"_server": "whois.nic.bosch", "extend": "com", "_test": "nic.bosch"}
ZZ["bostik"] = {"_server": "whois.nic.bostik", "extend": "com", "_test": "nic.bostik"}
ZZ["boston"] = {"_server": "whois.nic.boston", "extend": "com", "_test": "nic.boston"}
ZZ["bot"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["boutique"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["box"] = {"_server": "whois.nic.box", "extend": "com", "_test": "nic.box"}
ZZ["bradesco"] = {"_server": "whois.nic.bradesco", "extend": "com", "_test": "nic.bradesco"}
ZZ["bridgestone"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["broadway"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["broker"] = {"_privateRegistry": True}  # whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["brother"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["brussels"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.brussels gone, 2026-12
ZZ["builders"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["build"] = {"extend": "_centralnic", "_server": "whois.nic.build"}
ZZ["business"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["buy"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["buzz"] = {"extend": "amsterdam", "_server": "whois.nic.buzz"}
ZZ["bw"] = {"_server": "whois.nic.net.bw", "_test": "net.bw", "extend": "com"}
ZZ["cab"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["ca"] = {"extend": "com"}
ZZ["cafe"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["call"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["cal"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["camera"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["cam"] = {"extend": "_centralnic", "_server": "whois.nic.cam"}
ZZ["camp"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["canon"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["capetown"] = {"_server": "whois.nic.capetown", "extend": "com", "_test": "nic.capetown"}
ZZ["capital"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["capitalone"] = {"_server": "whois.nic.capitalone", "extend": "com", "_test": "nic.capitalone"}
ZZ["cards"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["career"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["careers"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["care"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["car"] = {"extend": "_centralnic", "_server": "whois.nic.car"}
ZZ["cars"] = {"extend": "_centralnic", "_server": "whois.nic.cars"}
ZZ["casa"] = {"extend": "ac", "registrant_country": R(r"Registrant Country:\s+(.+)")}
ZZ["case"] = {"_server": "whois.nic.case", "extend": "com", "_test": "nic.case"}
ZZ["cash"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["casino"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["catering"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["cat"] = {"extend": "com", "_server": "whois.nic.cat", "_test": "nic.cat"}
ZZ["catholic"] = {"_server": "whois.nic.catholic", "extend": "com", "_test": "nic.catholic"}
ZZ["ca.ug"] = {"extend": "ug"}
ZZ["cba"] = {"_server": "whois.nic.cba", "extend": "com", "_test": "nic.cba"}
ZZ["cd"] = {"extend": "ac", "_server": "whois.nic.cd", "registrant_country": R(r"Registrant\s+Country:\s+(.+)"), "_test": "nic.cd"}
ZZ["center"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["ceo"] = {"extend": "_centralnic", "_server": "whois.nic.ceo"}
ZZ["cern"] = {"_server": "whois.nic.cern", "extend": "com"}
ZZ["cfa"] = {"_server": "whois.nic.cfa", "extend": "com", "_test": "nic.cfa"}
ZZ["cfd"] = {"extend": "_centralnic", "_server": "whois.nic.cfd"}
ZZ["chanel"] = {"_server": "whois.nic.chanel", "extend": "com", "_test": "nic.chanel"}
ZZ["channel"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["charity"] = {"extend": "_donuts", "_server": "whois.nic.charity", "_test": "nic.charity"}
ZZ["chat"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["cheap"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["chintai"] = {"_server": "whois.nic.chintai", "extend": "com", "_test": "nic.chintai"}
ZZ["christmas"] = {"extend": "_uniregistry", "_server": "whois.nic.christmas", "_test": "nic.christmas"}
ZZ["chrome"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["church"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["cipriani"] = {"_server": "whois.nic.cipriani", "extend": "com"}
ZZ["circle"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.circle gone, 2026-12
ZZ["ci"] = {"_server": "whois.nic.ci", "extend": "com", "_test": "nic.ci"}
ZZ["city"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["claims"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["cleaning"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["click"] = {"extend": "com"}
ZZ["clinic"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["clinique"] = {"_server": "whois.nic.clinique", "extend": "com", "_test": "nic.clinique"}
ZZ["clothing"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["cloud"] = {"extend": "com"}
ZZ["club"] = {"extend": "com"}
ZZ["clubmed"] = {"_server": "whois.nic.clubmed", "extend": "com", "_test": "nic.clubmed"}
ZZ["cm"] = {"extend": "com"}
ZZ["coach"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["co.cr"] = {"extend": "cr"}
ZZ["codes"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["co"] = {"extend": "biz", "status": R(r"Status:\s?(.+)")}
ZZ["coffee"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["co.ke"] = {"extend": "ke"}
ZZ["college"] = {"extend": "_centralnic", "_server": "whois.nic.college"}
ZZ["cologne"] = {"_server": "whois.ryce-rsp.com", "extend": "com"}
ZZ["com.af"] = {"extend": "af"}
ZZ["com.ag"] = {"extend": "ac"}
ZZ["com.au"] = {"extend": "au"}
ZZ["com.bo"] = {"extend": "bo"}
ZZ["com.cn"] = {"extend": "cn"}
ZZ["com.et"] = {"extend": "et", "_test": "google.com.et"}
ZZ["com.ly"] = {"extend": "ly"}
ZZ["commbank"] = {"_server": "whois.nic.commbank", "extend": "com", "_test": "nic.commbank"}
ZZ["com.mo"] = {"extend": "mo"}
ZZ["community"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["company"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["compare"] = {"_server": "whois.nic.compare", "extend": "com", "_test": "nic.compare"}
ZZ["computer"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["com.ru"] = {"extend": "ru", "_server": "whois.nic.ru", "_test": "mining.com.ru"}
ZZ["comsec"] = {"_server": "whois.nic.comsec", "extend": "com", "_test": "nic.comsec"}
ZZ["com.tw"] = {"extend": "tw"}
ZZ["com.ua"] = {"extend": "ua"}
ZZ["com.ve"] = {"extend": "ve"}
ZZ["condos"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["construction"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["consulting"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["contact"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["contractors"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["cooking"] = {"_server": "whois.nic.cooking", "extend": "com", "_test": "nic.cooking"}
ZZ["cool"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["coop"] = {"extend": "_centralnic", "_server": "whois.nic.coop"}
ZZ["coop.rw"] = {"extend": "rw"}
ZZ["corsica"] = {"_server": "whois.nic.corsica", "extend": "com", "_test": "nic.corsica"}
ZZ["co.rw"] = {"extend": "rw"}
ZZ["co.ug"] = {"extend": "ug"}
ZZ["country"] = {"_server": "whois.registry.click", "extend": "com", "_test": "nic.country"}
ZZ["coupons"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["courses"] = {"extend": "com"}
ZZ["co.ve"] = {"extend": "ve"}
ZZ["co.za"] = {"extend": "za", "_server": "coza-whois.registry.net.za"}
ZZ["cpa"] = {"_server": "whois.nic.cpa", "extend": "com", "_test": "nic.cpa"}
ZZ["creditcard"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["credit"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["creditunion"] = {"_server": "whois.nic.creditunion", "extend": "com", "_test": "nic.creditunion"}
ZZ["cr"] = {"extend": "cz"}
ZZ["cricket"] = {"extend": "com", "_server": "whois.nic.cricket", "_test": "nic.cricket"}
ZZ["crown"] = {"_server": "whois.nic.crown", "_test": "nic.crown", "extend": "com"}
ZZ["crs"] = {"_server": "whois.nic.crs", "_test": "nic.crs", "extend": "com"}
ZZ["cruise"] = {"_server": "whois.nic.cruise", "extend": "com", "_test": "nic.cruise"}
ZZ["cruises"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["cuisinella"] = {"_server": "whois.nic.cuisinella", "extend": "com", "_test": "nic.cuisinella"}
ZZ["cx"] = {"extend": "com"}
ZZ["cymru"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.cymru gone, 2026-12
ZZ["cyou"] = {"extend": "_centralnic", "_server": "whois.nic.cyou"}
ZZ["dad"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["dance"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["data"] = {"_server": "whois.nic.data", "extend": "com", "_test": "nic.data"}
ZZ["date"] = {"extend": "com", "_server": "whois.nic.date", "_test": "nic.date"}
ZZ["dating"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["datsun"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["day"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["dclk"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["dds"] = {"_server": "whois.nic.dds", "extend": "com", "_test": "nic.dds"}
ZZ["dealer"] = {"extend": "_centralnic", "_server": "whois.nic.dealer"}
ZZ["deal"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["deals"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["degree"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["delivery"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["deloitte"] = {"_server": "whois.nic.deloitte", "extend": "com", "_test": "nic.deloitte"}
ZZ["delta"] = {"_server": "whois.nic.delta", "extend": "com", "_test": "nic.delta"}
ZZ["democrat"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["dental"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["dentist"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["desi"] = {"_privateRegistry": True}  # centralnic: DOMAIN NOT FOUND (ICANN EBERO now), rdap only (iana), 2026-12
ZZ["design"] = {"extend": "ac"}
ZZ["dev"] = {"extend": "com"}
ZZ["diamonds"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["diet"] = {"extend": "_uniregistry", "_server": "whois.nic.diet", "_test": "nic.diet"}
ZZ["digital"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["direct"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["directory"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["discount"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["dish"] = {"_server": "whois.nic.dish", "extend": "com", "_test": "nic.dish"}
ZZ["diy"] = {"_server": "whois.registry.click", "extend": "com", "_test": "nic.diy"}
ZZ["dm"] = {"_server": "whois.dmdomains.dm", "extend": "com"}
ZZ["dnp"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["docs"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["doctor"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["do"] = {"extend": "bzh", "_server": "whois.nic.do", "_test": "nic.do"}
ZZ["dog"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["domains"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["dot"] = {"_server": "whois.nic.dot", "extend": "com", "_test": "nic.dot"}
ZZ["drive"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["dtv"] = {"_server": "whois.nic.dtv", "extend": "com", "_test": "nic.dtv"}
ZZ["dubai"] = {"_server": "whois.nic.dubai", "extend": "com", "_test": "nic.dubai"}
ZZ["durban"] = {"_server": "whois.nic.durban", "extend": "com", "_test": "nic.durban"}
ZZ["dvag"] = {"_server": "whois.nic.dvag", "extend": "com", "_test": "nic.dvag"}
ZZ["dvr"] = {"_server": "whois.nic.dvr", "extend": "com", "_test": "nic.dvr"}
ZZ["earth"] = {"_server": "whois.nic.earth", "extend": "com", "_test": "nic.earth"}
ZZ["eat"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["eco"] = {"_server": "whois.nic.eco", "extend": "com", "_test": "nic.eco"}
ZZ["edeka"] = {"_server": "whois.nic.edeka", "extend": "com"}
ZZ["ed.jp"] = {"extend": "co.jp"}
ZZ["education"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["edu.tr"] = {"extend": "com.tr", "_server": "whois.trabis.gov.tr", "_test": "anadolu.edu.tr"}
ZZ["edu.ua"] = {"extend": "ua", "creation_date": R(r"\ncreated:\s+0-UANIC\s+(.+)")}
ZZ["email"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["emerck"] = {"_server": "whois.nic.emerck", "extend": "com"}
ZZ["energy"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["engineer"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["engineering"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["enterprises"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["epson"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["equipment"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["ericsson"] = {"_server": "whois.nic.ericsson", "extend": "com", "_test": "nic.ericsson"}
ZZ["erni"] = {"_server": "whois.nic.erni", "extend": "com", "_test": "nic.erni"}
ZZ["esq"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["estate"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["et"] = {"extend": "com", "_server": "whois.ethiotelecom.et"}
ZZ["eurovision"] = {"_server": "whois.nic.eurovision", "extend": "com", "_test": "nic.eurovision"}
ZZ["eus"] = {"extend": "ac"}
ZZ["events"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["exchange"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["expert"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["exposed"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["express"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["extraspace"] = {"_server": "whois.nic.extraspace", "extend": "com"}
ZZ["fage"] = {"_server": "whois.nic.fage", "extend": "com"}
ZZ["fail"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["fairwinds"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["faith"] = {"extend": "com", "_server": "whois.nic.faith", "_test": "nic.faith"}
ZZ["family"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["fan"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["fans"] = {"extend": "_centralnic", "_server": "whois.nic.fans"}
ZZ["farm"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["fashion"] = {"extend": "com", "_server": "whois.nic.fashion", "_test": "nic.fashion"}
ZZ["fast"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["fedex"] = {"_server": "whois.nic.fedex", "extend": "com", "_test": "nic.fedex"}
ZZ["feedback"] = {"extend": "_centralnic", "_server": "whois.registry.click", "_test": "nic.feedback"}
ZZ["ferrari"] = {"_server": "whois.nic.ferrari", "extend": "com", "_test": "nic.ferrari"}
ZZ["fidelity"] = {"_server": "whois.nic.fidelity", "extend": "com", "_test": "nic.fidelity"}
ZZ["fido"] = {"_server": "whois.nic.fido", "extend": "com"}
ZZ["film"] = {"_server": "whois.nic.film", "extend": "com", "_test": "nic.film"}
ZZ["final"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["finance"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["financial"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["fire"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["firestone"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["firmdale"] = {"_server": "whois.nic.firmdale", "extend": "com", "_test": "nic.firmdale"}
ZZ["fish"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["fishing"] = {"_server": "whois.nic.fishing", "extend": "com", "_test": "nic.fishing"}
ZZ["fit"] = {"extend": "com"}
ZZ["fitness"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["fj"] = {"_privateRegistry": True}  # whois.nic.fj NXDOMAIN, iana www.whois.fj refuses port 43, rdap only, 2026-12
ZZ["flights"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["florist"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["flowers"] = {"extend": "_uniregistry", "_server": "whois.nic.flowers", "_test": "nic.flowers"}
ZZ["fly"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["fm"] = {"extend": "com"}
ZZ["fo"] = {"extend": "com", "registrant": None}
ZZ["foo"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["football"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["forex"] = {"_privateRegistry": True}  # whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["forsale"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["forum"] = {"extend": "_centralnic", "_server": "whois.registry.click", "_test": "nic.forum"}
ZZ["foundation"] = {"extend": "_donuts", "_server": "whois.nic.foundation", "_test": "nic.foundation"}
ZZ["fox"] = {"_server": "whois.nic.fox", "extend": "com", "_test": "nic.fox"}
ZZ["free"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["fresenius"] = {"_server": "whois.nic.fresenius", "extend": "com", "_test": "nic.fresenius"}
ZZ["frl"] = {"extend": "_centralnic", "_server": "whois.nic.frl"}
ZZ["frogans"] = {"_server": "whois.nic.frogans", "extend": "com", "_test": "nic.frogans"}
ZZ["fujitsu"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["fund"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["fun"] = {"extend": "_centralnic", "_server": "whois.nic.fun", "_test": "nic.fun"}
ZZ["furniture"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["futbol"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["fyi"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["gallery"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["gallo"] = {"_server": "whois.nic.gallo", "extend": "com", "_test": "nic.gallo"}
ZZ["gallup"] = {"_server": "whois.nic.gallup", "extend": "com", "_test": "nic.gallup"}
ZZ["gal"] = {"_server": "whois.nic.gal", "extend": "com", "_test": "nic.gal"}
ZZ["game"] = {"extend": "amsterdam", "_server": "whois.nic.game"}
ZZ["games"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["garden"] = {"extend": "com", "_server": "whois.nic.garden", "_test": "nic.garden"}
ZZ["gay"] = {"extend": "com", "_server": "whois.nic.gay", "_test": "nic.gay"}
ZZ["gbiz"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["gd"] = {"extend": "com"}
ZZ["gdn"] = {"_privateRegistry": True}  # whois.nic.gdn NXDOMAIN (also at iana), rdap only, 2026-12
ZZ["gea"] = {"_privateRegistry": True}  # whois.nic.gea NXDOMAIN (also at iana), rdap only, 2026-12
ZZ["gent"] = {"extend": "_centralnic", "_server": "whois.nic.gent"}
ZZ["genting"] = {"_server": "whois.nic.genting", "extend": "com", "_test": "nic.genting"}
ZZ["geo.jp"] = {"extend": "co.jp"}
ZZ["george"] = {"_server": "whois.nic.george", "extend": "com", "_test": "nic.george"}
ZZ["ge"] = {"_server": "whois.nic.ge", "extend": "ac", "updated_date": None, "_test": "nic.ge", "registrant": R(r"Registrant:\s*([^\n]*)\n")}
ZZ["gf"] = {"extend": "fr", "_server": "whois.nic.gf", "_test": "nic.gf"}
ZZ["ggee"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["gift"] = {"extend": "_uniregistry", "_server": "whois.registry.gift", "_test": "nic.gift"}
ZZ["gifts"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["gi"] = {"_server": "whois.identitydigital.services", "extend": "com", "_test": "gibtelecom.gi"}
ZZ["gives"] = {"extend": "_donuts", "_server": "whois.nic.gives", "_test": "nic.gives"}
ZZ["giving"] = {"_server": "whois.nic.giving", "extend": "com", "_test": "nic.giving"}
ZZ["glass"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["gle"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["globo"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["gl"] = {"_server": "whois.nic.gl", "extend": "com", "_test": "nic.gl"}
ZZ["gmail"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["gmbh"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["gmo"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["gmx"] = {"_server": "whois.nic.gmx", "extend": "com", "_test": "nic.gmx"}
ZZ["godaddy"] = {"_server": "whois.nic.godaddy", "extend": "com", "_test": "nic.godaddy"}
ZZ["go.jp"] = {"extend": "co.jp"}
ZZ["go.ke"] = {"extend": "ke"}
ZZ["gold"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["goldpoint"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["golf"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["goodyear"] = {"_server": "whois.nic.goodyear", "extend": "com", "_test": "nic.goodyear"}
ZZ["google"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["goog"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["gop"] = {"_privateRegistry": True}  # whois.nic.gop NXDOMAIN (also at iana), rdap only, 2026-12
ZZ["go.th"] = {"extend": "co.th"}
ZZ["got"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.got gone, 2026-12
ZZ["gov.bn"] = {"_server": "whois.bnnic.bn", "_test": "egc.gov.bn", "extend": "com"}
ZZ["gov"] = {"extend": "com"}
ZZ["gov.rw"] = {"extend": "rw"}
ZZ["gov.tr"] = {"extend": "com.tr", "_server": "whois.trabis.gov.tr", "_test": "www.turkiye.gov.tr"}
ZZ["gp"] = {"_server": "whois.nic.gp", "_test": "nic.gp", "extend": "com"}
ZZ["gq"] = {"_privateRegistry": True}  # iana whois.dominio.gq answers 'This TLD has no whois server', no rdap, 2026-12
ZZ["graphics"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["gratis"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["green"] = {"extend": "com"}
ZZ["gripe"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["gr.jp"] = {"extend": "co.jp"}
ZZ["group"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["gs"] = {"_server": "whois.nic.gs", "extend": "com", "_test": "nic.gs"}
ZZ["gucci"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["guge"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["guide"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["guitars"] = {"extend": "_uniregistry", "_server": "whois.nic.guitars", "_test": "nic.guitars"}
ZZ["guru"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["gy"] = {"extend": "com"}
ZZ["hair"] = {"extend": "_centralnic", "_server": "whois.nic.hair"}
ZZ["hamburg"] = {"_server": "whois.nic.hamburg", "extend": "com", "_test": "nic.hamburg"}
ZZ["hangout"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["haus"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["hdfcbank"] = {"_server": "whois.nic.hdfcbank", "extend": "com", "_test": "nic.hdfcbank"}
ZZ["hdfc"] = {"_server": "whois.nic.hdfc", "extend": "com", "_test": "nic.hdfc"}
ZZ["healthcare"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["health"] = {"extend": "com", "_server": "whois.nic.health", "_test": "nic.health"}
ZZ["help"] = {"extend": "_uniregistry", "_server": "whois.nic.help", "_test": "nic.help"}
ZZ["here"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["hermes"] = {"_server": "whois.nic.hermes", "extend": "com"}
ZZ["hiphop"] = {"extend": "com", "_server": "whois.nic.hiphop", "_test": "nic.hiphop"}
ZZ["hisamitsu"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["hitachi"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["hiv"] = {"_server": "whois.registry.click", "extend": "com", "_test": "nic.hiv"}
ZZ["hkt"] = {"_server": "whois.nic.hkt", "extend": "com", "_test": "nic.hkt"}
ZZ["hm"] = {"_server": "whois.registry.hm", "_test": "registry.hm", "extend": "com"}
ZZ["hn"] = {"extend": "com"}  # Honduras
ZZ["hockey"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["holdings"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["holiday"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["homedepot"] = {"_server": "whois.nic.homedepot", "extend": "com", "_test": "nic.homedepot"}
ZZ["homes"] = {"extend": "_centralnic", "_server": "whois.nic.homes"}
ZZ["honda"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
# ZZ["hopto.org"] = {"_privateRegistry": True}  # dynamic dns without any whois
ZZ["horse"] = {"_server": "whois.nic.horse", "extend": "com", "_test": "nic.horse"}
ZZ["hospital"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["host"] = {"extend": "_centralnic", "_server": "whois.nic.host", "_test": "nic.host"}
ZZ["hosting"] = {"extend": "_uniregistry", "_server": "whois.nic.hosting", "_test": "nic.hosting"}
ZZ["hot"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["house"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["how"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["ht"] = {"_server": "whois.nic.ht", "extend": "com", "_test": "nic.ht"}
ZZ["hughes"] = {"_server": "whois.nic.hughes", "extend": "com", "_test": "nic.hughes"}
ZZ["hyundai"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["ibm"] = {"_server": "whois.nic.ibm", "extend": "com", "_test": "nic.ibm"}
ZZ["icbc"] = {"_server": "whois.nic.icbc", "extend": "com", "_test": "nic.icbc"}
ZZ["ice"] = {"_server": "whois.nic.ice", "extend": "com", "_test": "nic.ice"}
ZZ["icu"] = {"extend": "_centralnic", "_server": "whois.nic.icu"}
ZZ["ie"] = {"extend": "com"}  # Ireland
ZZ["ifm"] = {"_server": "whois.nic.ifm", "extend": "com", "_test": "nic.ifm"}
ZZ["ikano"] = {"_server": "whois.nic.ikano", "extend": "com", "_test": "nic.ikano"}
ZZ["imamat"] = {"_server": "whois.nic.imamat", "extend": "com"}
ZZ["imdb"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["immobilien"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["immo"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["inc"] = {"extend": "_centralnic", "_server": "whois.nic.inc"}
ZZ["industries"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["in"] = {"extend": "com", "_server": "whois.nixiregistry.in"}
ZZ["infiniti"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["info.ke"] = {"extend": "ke"}
ZZ["info.ve"] = {"extend": "ve"}
ZZ["ing"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["ink"] = {"extend": "amsterdam", "_server": "whois.nic.ink"}
ZZ["institute"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["insurance"] = {"_server": "whois.nic.insurance", "extend": "com", "_test": "nic.insurance"}
ZZ["insure"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["international"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["in.th"] = {"extend": "co.th"}
ZZ["int"] = {"_server": "whois.iana.org", "_test": "eu.int", "extend": "cz"}
ZZ["investments"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["io"] = {"extend": "com", "expiration_date": R(r"\nRegistry Expiry Date:\s?(.+)")}
ZZ["iq"] = {"_privateRegistry": True}  # whois.cmc.iq NXDOMAIN (also at iana), no rdap, 2026-12
ZZ["irish"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["ismaili"] = {"_server": "whois.nic.ismaili", "extend": "com"}
ZZ["istanbul"] = {"_server": "whois.nic.istanbul", "extend": "com"}
ZZ["ist"] = {"_server": "whois.nic.ist", "extend": "com"}
ZZ["itv"] = {"_server": "whois.nic.itv", "extend": "com"}
ZZ["jaguar"] = {"_server": "whois.nic.jaguar", "extend": "com", "_test": "nic.jaguar"}
ZZ["java"] = {"_server": "whois.nic.java", "extend": "com", "_test": "nic.java"}
ZZ["jcb"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["jeep"] = {"_server": "whois.nic.jeep", "extend": "com"}
ZZ["je"] = {"extend": "gg"}
ZZ["jetzt"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["jewelry"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["jio"] = {"_server": "whois.nic.jio", "extend": "com", "_test": "nic.jio"}
ZZ["jll"] = {"_server": "whois.nic.jll", "extend": "com"}
ZZ["jobs"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["joburg"] = {"_server": "whois.nic.joburg", "extend": "com", "_test": "nic.joburg"}
ZZ["jot"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.jot gone, 2026-12
ZZ["joy"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["juegos"] = {"_privateRegistry": True}  # whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["kaufen"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["kddi"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["ke"] = {"extend": "com", "_server": "whois.kenic.or.ke"}
ZZ["kerryhotels"] = {"_server": "whois.nic.kerryhotels", "extend": "com", "_test": "nic.kerryhotels"}
ZZ["kerryproperties"] = {"_server": "whois.nic.kerryproperties", "extend": "com", "_test": "nic.kerryproperties"}
ZZ["kfh"] = {"_server": "whois.nic.kfh", "extend": "com", "_test": "nic.kfh"}
ZZ["kia"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["kids"] = {"_server": "whois.nic.kids", "extend": "com"}
ZZ["ki"] = {"extend": "com", "_server": "whois.nic.ki", "_test": None}  # kiribati never answeres
ZZ["kim"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.kim gone, 2026-12
ZZ["kindle"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["kitchen"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["kiwi"] = {"extend": "com"}
ZZ["kn"] = {"extend": "com"}  # Saint Kitts and Nevis
ZZ["koeln"] = {"_server": "whois.ryce-rsp.com", "extend": "com"}
ZZ["komatsu"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["kosher"] = {"_server": "whois.nic.kosher", "extend": "com", "_test": "nic.kosher"}
ZZ["krd"] = {"_server": "whois.nic.krd", "extend": "com", "_test": "nic.krd"}
ZZ["kred"] = {"extend": "_centralnic", "_server": "whois.centralnic.com"}
ZZ["kuokgroup"] = {"_server": "whois.nic.kuokgroup", "extend": "com", "_test": "nic.kuokgroup"}
ZZ["kyoto"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["ky"] = {"_server": "whois.kyregistry.ky", "extend": "com"}
ZZ["lacaixa"] = {"_server": "whois.nic.lacaixa", "extend": "com", "_test": "nic.lacaixa"}
ZZ["la"] = {"extend": "com"}
ZZ["lamborghini"] = {"_server": "whois.nic.lamborghini", "extend": "com"}
ZZ["lamer"] = {"_server": "whois.nic.lamer", "extend": "com", "_test": "nic.lamer"}
ZZ["land"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["landrover"] = {"_server": "whois.nic.landrover", "extend": "com", "_test": "nic.landrover"}
ZZ["lasalle"] = {"_server": "whois.nic.lasalle", "extend": "com"}
ZZ["lat"] = {"extend": "com"}
ZZ["latino"] = {"_server": "whois.nic.latino", "extend": "com", "_test": "nic.latino"}
ZZ["latrobe"] = {"_server": "whois.nic.latrobe", "extend": "com", "_test": "nic.latrobe"}
ZZ["law"] = {"_server": "whois.nic.law", "extend": "com", "_test": "nic.law"}
ZZ["lawyer"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["lb"] = {"_server": "whois.lbdr.org.lb", "extend": "com"}
ZZ["lc"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois2.afilias-grs.net gone, 2026-12
ZZ["lds"] = {"_server": "whois.nic.lds", "extend": "com", "_test": "nic.lds"}
ZZ["lease"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["leclerc"] = {"_server": "whois.nic.leclerc", "extend": "com", "_test": "nic.leclerc"}
ZZ["lefrak"] = {"_server": "whois.nic.lefrak", "extend": "com", "_test": "nic.lefrak"}
ZZ["legal"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["lego"] = {"_server": "whois.nic.lego", "extend": "com", "_test": "nic.lego"}
ZZ["lexus"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["lgbt"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.lgbt gone, 2026-12
ZZ["lg.jp"] = {"extend": "co.jp"}
ZZ["lidl"] = {"_server": "whois.nic.lidl", "extend": "com", "_test": "nic.lidl"}
ZZ["life"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["lifestyle"] = {"_server": "whois.registry.click", "extend": "com", "_test": "nic.lifestyle"}
ZZ["lighting"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["like"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["limited"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["limo"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["link"] = {"extend": "amsterdam", "_server": "whois.uniregistry.net"}
ZZ["live"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["llc"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.llc gone, 2026-12
ZZ["llp"] = {"_server": "whois.nic.llp", "extend": "com", "_test": "nic.llp"}
ZZ["loan"] = {"extend": "com", "_server": "whois.nic.loan", "_test": "nic.loan"}
ZZ["loans"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["locker"] = {"_server": "whois.nic.locker", "extend": "com", "_test": "nic.locker"}
ZZ["locus"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["lol"] = {"extend": "amsterdam", "_server": "whois.nic.lol"}
ZZ["london"] = {"extend": "_centralnic", "_server": "whois.nic.london"}
ZZ["lotte"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["lotto"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.lotto gone, 2026-12
ZZ["love"] = {"extend": "ac", "registrant_country": R(r"Registrant\s+Country:\s+(.+)")}
ZZ["lplfinancial"] = {"_server": "whois.nic.lplfinancial", "extend": "com", "_test": "nic.lplfinancial"}
ZZ["lpl"] = {"_server": "whois.nic.lpl", "extend": "com", "_test": "nic.lpl"}
ZZ["ls"] = {"extend": "cz", "_server": "whois.nic.ls", "_test": "nic.ls"}
ZZ["ltda"] = {"_server": "whois.nic.ltda", "extend": "com"}
ZZ["ltd"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["lundbeck"] = {"_server": "whois.nic.lundbeck", "extend": "com", "_test": "nic.lundbeck"}
ZZ["luxe"] = {"_server": "whois.nic.luxe", "extend": "com", "_test": "nic.luxe"}
ZZ["luxury"] = {"extend": "_centralnic", "_server": "whois.nic.luxury"}
ZZ["lviv.ua"] = {"extend": "com"}
ZZ["ly"] = {"extend": "ac", "_server": "whois.nic.ly", "registrant_country": R(r"Registrant\s+Country:\s+(.+)"), "_test": "nic.ly"}
ZZ["madrid"] = {"_server": "whois.nic.madrid", "extend": "com", "_test": "nic.madrid"}
ZZ["ma"] = {"extend": "ac", "_server": "whois.registre.ma", "registrar": R(r"Sponsoring Registrar:\s*(.+)")}
ZZ["maison"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["makeup"] = {"extend": "_centralnic", "_server": "whois.nic.makeup"}
ZZ["management"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["mango"] = {"_server": "whois.nic.mango", "extend": "com", "_test": "nic.mango"}
ZZ["man"] = {"_server": "whois.nic.man", "extend": "com", "_test": "nic.man"}
ZZ["map"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["market"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["marketing"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["markets"] = {"_privateRegistry": True}  # whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["marriott"] = {"_server": "whois.nic.marriott", "extend": "com"}
ZZ["mba"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["mckinsey"] = {"_server": "whois.nic.mckinsey", "extend": "com", "_test": "nic.mckinsey"}
ZZ["media"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["med"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["meet"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["me.ke"] = {"extend": "ke"}
ZZ["melbourne"] = {"_server": "whois.nic.melbourne", "extend": "com", "_test": "nic.melbourne"}
ZZ["meme"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["memorial"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["men"] = {"_server": "whois.nic.men", "extend": "com", "_test": "nic.men"}
ZZ["menu"] = {"_server": "whois.nic.menu", "extend": "com", "_test": "nic.menu"}
ZZ["mg"] = {"extend": "ac", "registrant_country": R(r"Registrant\s+Country:\s+(.+)")}
ZZ["miami"] = {"_server": "whois.nic.miami", "extend": "com", "_test": "nic.miami"}
ZZ["mil.rw"] = {"extend": "rw"}
ZZ["mini"] = {"_server": "whois.nic.mini", "extend": "com", "_test": "nic.mini"}
ZZ["mit"] = {"_server": "whois.nic.mit", "extend": "com"}
ZZ["mitsubishi"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["mls"] = {"_server": "whois.nic.mls", "extend": "com", "_test": "nic.mls"}
ZZ["mma"] = {"_server": "whois.nic.mma", "extend": "com", "_test": "nic.mma"}
ZZ["mm"] = {"_server": "whois.registry.gov.mm", "_test": "registry.gov.mm", "extend": "com"}
ZZ["mn"] = {"extend": "com", "_server": "whois.nic.mn", "_test": "nic.mn"}
ZZ["mobi.ke"] = {"extend": "ke"}
ZZ["mobile"] = {"_server": "whois.nic.mobile", "extend": "com", "_test": "nic.mobile"}
ZZ["moda"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["moe"] = {"extend": "ac", "registrant_country": R(r"Registrant\s+Country:\s+(.+)")}
ZZ["moi"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["mom"] = {"_server": "whois.nic.mom", "extend": "com", "_test": "nic.mom"}
ZZ["monash"] = {"_server": "whois.nic.monash", "extend": "com", "_test": "nic.monash"}
ZZ["money"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["monster"] = {"extend": "_centralnic", "_server": "whois.nic.monster"}
ZZ["mormon"] = {"_server": "whois.nic.mormon", "extend": "com", "_test": "nic.mormon"}
ZZ["mortgage"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["moscow"] = {"_server": "whois.nic.moscow", "extend": "com", "_test": "nic.moscow"}
ZZ["motorcycles"] = {"extend": "_centralnic", "_server": "whois.nic.motorcycles"}
ZZ["mov"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["movie"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["mq"] = {"extend": "fr", "_server": "whois.nic.mq", "_test": "nic.mq"}
ZZ["mr"] = {"_server": "whois.nic.mr", "extend": "com", "_test": "nic.mr"}
ZZ["mtn"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["mtr"] = {"_server": "whois.nic.mtr", "extend": "com", "_test": "nic.mtr"}
ZZ["mu"] = {"extend": "bank"}
ZZ["museum"] = {"_server": "whois.nic.museum", "extend": "com", "_test": "nic.museum"}
ZZ["music"] = {"_server": "whois.registryservices.music", "extend": "com", "_test": "nic.music"}
ZZ["mw"] = {"_server": "whois.nic.mw", "_test": "nic.mw", "extend": "fr"}
ZZ["mz"] = {"_server": "whois.nic.mz", "extend": "com", "_test": "nic.mz"}
ZZ["nab"] = {"_server": "whois.nic.nab", "extend": "com", "_test": "nic.nab"}
ZZ["nagoya"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["name"] = {"extend": "com", "status": R(r"Domain Status:\s?(.+)")}
ZZ["na"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.na-nic.com.na gone, 2026-12
ZZ["navy"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["nec"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["ne.jp"] = {"extend": "co.jp"}
ZZ["ne.ke"] = {"extend": "ke"}
ZZ["netbank"] = {"_server": "whois.nic.netbank", "extend": "com", "_test": "nic.netbank"}
ZZ["net"] = {"extend": "com"}
ZZ["net.rw"] = {"extend": "rw"}
ZZ["net.tr"] = {"extend": "com.tr", "_server": "whois.trabis.gov.tr", "_test": "trt.net.tr"}
ZZ["net.ua"] = {"extend": "ua"}
ZZ["net.ve"] = {"extend": "ve"}
ZZ["network"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["net.za"] = {"extend": "za", "_server": "net-whois.registry.net.za"}
ZZ["new"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["news"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["nextdirect"] = {"_server": "whois.nic.nextdirect", "extend": "com", "_test": "nic.nextdirect"}
ZZ["next"] = {"_server": "whois.nic.next", "extend": "com", "_test": "nic.next"}
ZZ["nexus"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["nf"] = {"_server": "whois.nic.nf", "extend": "com", "_test": "nic.nf"}
ZZ["ngo"] = {"_server": "whois.nic.ngo", "extend": "com", "_test": "nic.ngo"}
ZZ["ng"] = {"_server": "whois.nic.net.ng", "extend": "ac", "registrant_country": R(r"Registrant Country:\s+(.+)")}
ZZ["nhk"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["nico"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["nikon"] = {"_server": "whois.nic.nikon", "extend": "com", "_test": "nic.nikon"}
ZZ["ninja"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["nissan"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["nissay"] = {"_server": "whois.nic.nissay", "extend": "com", "_test": "nic.nissay"}
ZZ["noip.com"] = {"_privateRegistry": True}
ZZ["noip.org"] = {"_privateRegistry": True}
ZZ["nokia"] = {"_server": "whois.nic.nokia", "extend": "com", "_test": "nic.nokia"}
ZZ["norton"] = {"_server": "whois.nic.norton", "extend": "com", "_test": "nic.norton"}
ZZ["nowruz"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["now"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["nowtv"] = {"_server": "whois.nic.nowtv", "extend": "com", "_test": "nic.nowtv"}
ZZ["nra"] = {"_server": "whois.nic.nra", "extend": "com"}
ZZ["nrw"] = {"extend": "com"}
ZZ["nu"] = {"extend": "se"}
ZZ["obi"] = {"_server": "whois.nic.obi", "extend": "com", "_test": "nic.obi"}
ZZ["observer"] = {"extend": "com", "_server": "whois.nic.observer", "_test": "nic.observer"}
ZZ["okinawa"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["olayangroup"] = {"_server": "whois.nic.olayangroup", "extend": "com", "_test": "nic.olayangroup"}
ZZ["olayan"] = {"_server": "whois.nic.olayan", "extend": "com", "_test": "nic.olayan"}
ZZ["ollo"] = {"_server": "whois.nic.ollo", "extend": "com", "_test": "nic.ollo"}
ZZ["omega"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["om"] = {"_server": "whois.registry.om", "extend": "com", "_test": "registry.om"}
ZZ["one"] = {"extend": "com", "_server": "whois.nic.one", "_test": "nic.one"}
ZZ["ong"] = {"extend": "ac", "registrant_country": R(r"Registrant Country:\s+(.+)")}
ZZ["onl"] = {"extend": "com"}
ZZ["online"] = {"extend": "_centralnic", "_server": "whois.nic.online", "_test": "nic.online"}
ZZ["ooo"] = {"extend": "_centralnic", "_server": "whois.nic.ooo"}
ZZ["oracle"] = {"_server": "whois.nic.oracle", "extend": "com", "_test": "nic.oracle"}
ZZ["orange"] = {"_server": "whois.nic.orange", "extend": "com", "_test": "nic.orange"}
ZZ["organic"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.organic gone, 2026-12
ZZ["org.rw"] = {"extend": "rw"}
ZZ["org.tr"] = {"extend": "com.tr", "_server": "whois.trabis.gov.tr", "_test": "dergipark.org.tr"}
ZZ["org.ve"] = {"extend": "ve"}
ZZ["org.za"] = {"extend": "za", "_server": "org-whois.registry.net.za"}
ZZ["origins"] = {"_server": "whois.nic.origins", "extend": "com", "_test": "nic.origins"}
ZZ["or.jp"] = {"extend": "co.jp"}
ZZ["or.ke"] = {"extend": "ke"}
ZZ["osaka"] = {"_server": "whois.nic.osaka", "extend": "com", "_test": "nic.osaka"}
ZZ["otsuka"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["ott"] = {"_server": "whois.nic.ott", "extend": "com", "_test": "nic.ott"}
ZZ["ovh"] = {"extend": "com", "_server": "whois.nic.ovh", "_test": "nic.ovh"}
ZZ["page"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["panasonic"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["paris"] = {"_server": "whois.nic.paris", "extend": "com", "_test": "nic.paris"}
ZZ["pars"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["partners"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["parts"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["party"] = {"extend": "com", "_server": "whois.nic.party", "_test": "nic.party"}
ZZ["pay"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["pccw"] = {"_server": "whois.nic.pccw", "extend": "com", "_test": "nic.pccw"}
ZZ["pe"] = {"extend": "com", "registrant": R(r"Registrant Name:\s?(.+)"), "admin": R(r"Admin Name:\s?(.+)")}
ZZ["pet"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["phd"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["philips"] = {"_server": "whois.nic.philips", "extend": "com", "_test": "nic.philips"}
ZZ["phone"] = {"_server": "whois.nic.phone", "extend": "com", "_test": "nic.phone"}
ZZ["photo"] = {"extend": "_uniregistry", "_server": "whois.nic.photo", "_test": "nic.photo"}
ZZ["photography"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["photos"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["physio"] = {"_server": "whois.nic.physio", "extend": "com", "_test": "nic.physio"}
ZZ["pics"] = {"extend": "ac"}
ZZ["pictures"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["pid"] = {"_server": "whois.registry.click", "extend": "com", "_test": "nic.pid"}
ZZ["pink"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.pink gone, 2026-12
ZZ["pin"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["pioneer"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["pizza"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["place"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["play"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["playstation"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["plumbing"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["plus"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["pm"] = {"extend": "re", "_server": "whois.nic.pm", "_test": "nic.pm"}
ZZ["pnc"] = {"_server": "whois.nic.pnc", "extend": "com", "_test": "nic.pnc"}
ZZ["pohl"] = {"_server": "whois.nic.pohl", "extend": "com", "_test": "nic.pohl"}
ZZ["poker"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.poker gone, 2026-12
ZZ["politie"] = {"_server": "whois.nic.politie", "extend": "com", "_test": "nic.politie"}
ZZ["porn"] = {"_server": "whois.nic.porn", "extend": "com", "_test": "nic.porn"}
ZZ["post"] = {"_server": "whois.nic.post", "_test": "us.post", "extend": "com"}
ZZ["press"] = {"extend": "_centralnic", "_server": "whois.nic.press", "_test": "nic.press"}
ZZ["prime"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["prod"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["productions"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["pro"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.pro gone, 2026-12
ZZ["prof"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["progressive"] = {"_server": "whois.nic.progressive", "extend": "com"}
ZZ["promo"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.promo gone, 2026-12
ZZ["properties"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["property"] = {"extend": "_uniregistry", "_server": "whois.registry.click", "_test": "nic.property"}
ZZ["protection"] = {"extend": "_centralnic", "_server": "whois.nic.protection"}
ZZ["pr"] = {"_server": "whois.identitydigital.services", "extend": "com"}
ZZ["pub"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["pwc"] = {"_server": "whois.nic.pwc", "extend": "com"}
ZZ["qa"] = {"_server": "whois.registry.qa", "extend": "com"}
ZZ["qpon"] = {"extend": "_centralnic", "_server": "whois.nic.qpon"}
ZZ["quebec"] = {"_server": "whois.nic.quebec", "extend": "com", "_test": "nic.quebec"}
ZZ["quest"] = {"extend": "_centralnic", "_server": "whois.nic.quest"}
ZZ["racing"] = {"extend": "com", "_server": "whois.nic.racing", "_test": "nic.racing"}
ZZ["radio"] = {"extend": "com", "_server": "whois.nic.radio", "_test": "nic.radio"}
ZZ["read"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["realestate"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["realtor"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["realty"] = {"_server": "whois.nic.realty", "extend": "com", "_test": "nic.realty"}
ZZ["recipes"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["red"] = {"extend": "com"}
ZZ["redumbrella"] = {"_server": "whois.nic.redumbrella", "extend": "com"}
ZZ["rehab"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["reise"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["reisen"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["reit"] = {"extend": "_centralnic", "_server": "whois.nic.reit"}
ZZ["reliance"] = {"_server": "whois.nic.reliance", "extend": "com", "_test": "nic.reliance"}
ZZ["ren"] = {"extend": "com", "_server": "whois.nic.ren", "_test": "nic.ren"}
ZZ["rentals"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["rent"] = {"extend": "_centralnic", "_server": "whois.nic.rent"}
ZZ["repair"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["report"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["republican"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["restaurant"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["rest"] = {"extend": "_centralnic", "_server": "whois.nic.rest", "_test": "nic.rest"}
ZZ["review"] = {"extend": "com", "_server": "whois.nic.review", "_test": "nic.review"}
ZZ["reviews"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["rexroth"] = {"_server": "whois.nic.rexroth", "extend": "com", "_test": "nic.rexroth"}
ZZ["richardli"] = {"_server": "whois.nic.richardli", "extend": "com", "_test": "nic.richardli"}
ZZ["rich"] = {"_server": "whois.nic.rich", "extend": "com"}
ZZ["ricoh"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["ril"] = {"_server": "whois.nic.ril", "extend": "com", "_test": "nic.ril"}
ZZ["rio"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["rip"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["rocks"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["rodeo"] = {"_server": "whois.nic.rodeo", "extend": "com", "_test": "nic.rodeo"}
ZZ["rogers"] = {"_server": "whois.nic.rogers", "extend": "com"}
ZZ["room"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["rsvp"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["rugby"] = {"_server": "whois.nic.rugby", "extend": "com", "_test": "nic.rugby"}
ZZ["ruhr"] = {"_server": "whois.nic.ruhr", "extend": "com", "_test": "nic.ruhr"}
ZZ["run"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["ru.rf"] = {"extend": "ru"}
ZZ["rwe"] = {"_server": "whois.nic.rwe", "extend": "com", "_test": "nic.rwe"}
ZZ["rw"] = {"extend": "com", "_server": "whois.ricta.org.rw"}
ZZ["ryukyu"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["saarland"] = {"extend": "_centralnic", "_server": "whois.nic.saarland"}
ZZ["safe"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["safety"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.safety gone, 2026-12
ZZ["sale"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["salon"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["samsclub"] = {"_server": "whois.nic.samsclub", "extend": "com", "_test": "nic.samsclub"}
ZZ["samsung"] = {"_server": "whois.nic.samsung", "extend": "com", "_test": "nic.samsung"}
ZZ["sandvikcoromant"] = {"_server": "whois.nic.sandvikcoromant", "extend": "com", "_test": "nic.sandvikcoromant"}
ZZ["sandvik"] = {"_server": "whois.nic.sandvik", "extend": "com", "_test": "nic.sandvik"}
ZZ["sanofi"] = {"_server": "whois.nic.sanofi", "extend": "com", "_test": "nic.sanofi"}
ZZ["sap"] = {"_server": "whois.nic.sap", "extend": "com", "_test": "nic.sap"}
ZZ["sarl"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["save"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["saxo"] = {"_server": "whois.nic.saxo", "extend": "com", "_test": "nic.saxo"}
ZZ["sb"] = {"extend": "com", "_server": "whois.nic.net.sb"}
ZZ["sbi"] = {"_server": "whois.nic.sbi", "extend": "com", "_test": "nic.sbi"}
ZZ["sbs"] = {"extend": "_centralnic", "_server": "whois.nic.sbs"}
ZZ["scb"] = {"_server": "whois.nic.scb", "extend": "com", "_test": "nic.scb"}
ZZ["schaeffler"] = {"_server": "whois.afilias-srs.net", "extend": "com"}
ZZ["schmidt"] = {"_server": "whois.nic.schmidt", "extend": "com", "_test": "nic.schmidt"}
ZZ["scholarships"] = {"_server": "whois.nic.scholarships", "extend": "com", "_test": "nic.scholarships"}
ZZ["school"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["schule"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["schwarz"] = {"_server": "whois.nic.schwarz", "extend": "com", "_test": "nic.schwarz"}
ZZ["science"] = {"extend": "com", "_server": "whois.nic.science", "_test": "nic.science"}
ZZ["sc.ke"] = {"extend": "ke"}
ZZ["scot"] = {"_server": "whois.nic.scot", "extend": "com", "_test": "nic.scot"}
ZZ["sc"] = {"_server": "whois.nic.sc", "extend": "com", "_test": "nic.sc"}
ZZ["sd"] = {"extend": "com", "_server": "whois.sdnic.sd"}
ZZ["search"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["seat"] = {"_server": "whois.nic.seat", "extend": "com", "_test": "nic.seat"}
ZZ["secure"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["security"] = {"extend": "_centralnic", "_server": "whois.nic.security"}
ZZ["seek"] = {"_server": "whois.nic.seek", "extend": "com", "_test": "nic.seek"}
ZZ["select"] = {"_server": "whois.nic.select", "extend": "com", "_test": "nic.select"}
ZZ["한국"] = {"_server": "whois.kr", "extend": "kr"}
ZZ["삼성"] = {"_server": "whois.kr", "extend": "kr"}
ZZ["닷컴"] = {"_server": "whois.nic.xn--mk1bu44c", "extend": "xn--mk1bu44c"}
ZZ["닷넷"] = {"_server": "whois.nic.xn--t60b56a", "extend": "xn--t60b56a"}
ZZ["services"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["seven"] = {"_server": "whois.nic.seven", "extend": "com", "_test": "nic.seven"}
ZZ["sew"] = {"_server": "whois.nic.sew", "extend": "com"}
ZZ["sex"] = {"_server": "whois.nic.sex", "extend": "com", "_test": "nic.sex"}
ZZ["sexy"] = {"extend": "_uniregistry", "_server": "whois.registry.click", "_test": "nic.sexy"}
ZZ["sfr"] = {"_server": "whois.nic.sfr", "extend": "com", "_test": "nic.sfr"}
ZZ["shangrila"] = {"_server": "whois.nic.shangrila", "extend": "com", "_test": "nic.shangrila"}
ZZ["sharp"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["shell"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["shia"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["shiksha"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.shiksha gone, 2026-12
ZZ["shoes"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["shop"] = {"extend": "com"}
ZZ["shopping"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["shouji"] = {"extend": "_teleinfo", "_server": "whois.teleinfo.cn"}
ZZ["show"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["silk"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["sina"] = {"_server": "whois.nic.sina", "extend": "com", "_test": "nic.sina"}
ZZ["singles"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["site"] = {"extend": "_centralnic", "_server": "whois.nic.site", "_test": "nic.site"}
ZZ["skin"] = {"extend": "_centralnic", "_server": "whois.nic.skin"}
ZZ["ski"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.ski gone, 2026-12
ZZ["sky"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["sl"] = {"extend": "com", "_server": "whois.nic.sl", "_test": "nic.sl"}
ZZ["sling"] = {"_server": "whois.nic.sling", "extend": "com", "_test": "nic.sling"}
ZZ["smart"] = {"_server": "whois.nic.smart", "extend": "com", "_test": "nic.smart"}
ZZ["smile"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["sncf"] = {"_server": "whois.nic.sncf", "extend": "com", "_test": "nic.sncf"}
ZZ["soccer"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["social"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["so"] = {"extend": "com"}
ZZ["softbank"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["software"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["solar"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["solutions"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["sony"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["soy"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["space"] = {"extend": "_centralnic", "_server": "whois.nic.space", "_test": "nic.space"}
ZZ["spa"] = {"_server": "whois.nic.spa", "extend": "com"}
ZZ["spb.ru"] = {"extend": "com.ru", "_test": "iac.spb.ru"}
ZZ["sport"] = {"_server": "whois.nic.sport", "extend": "com", "_test": "nic.sport"}
ZZ["spot"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["srl"] = {"_server": "whois.nic.srl", "extend": "ac", "registrant_country": R(r"Registrant Country:\s+(.+)")}
ZZ["ss"] = {"_server": "whois.nic.ss", "extend": "com", "_test": "nic.ss"}
ZZ["stada"] = {"_server": "whois.nic.stada", "extend": "com"}
ZZ["star"] = {"_server": "whois.nic.star", "extend": "com", "_test": "nic.star"}
ZZ["statebank"] = {"_server": "whois.nic.statebank", "extend": "com", "_test": "nic.statebank"}
ZZ["stcgroup"] = {"_server": "whois.nic.stcgroup", "extend": "com", "_test": "nic.stcgroup"}
ZZ["stc"] = {"_server": "whois.nic.stc", "extend": "com", "_test": "nic.stc"}
ZZ["stockholm"] = {"_server": "whois.nic.stockholm", "extend": "com"}
ZZ["storage"] = {"extend": "_centralnic", "_server": "whois.nic.storage"}
ZZ["store"] = {"extend": "_centralnic", "_server": "whois.nic.store", "_test": "nic.store"}
ZZ["stream"] = {"_server": "whois.nic.stream", "extend": "com", "_test": "nic.stream"}
ZZ["studio"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["study"] = {"extend": "com"}
ZZ["style"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["sucks"] = {"_server": "whois.nic.sucks", "extend": "com", "_test": "nic.sucks"}
ZZ["su"] = {"extend": "ru"}
ZZ["supplies"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["supply"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["support"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["surf"] = {"_server": "whois.nic.surf", "extend": "com", "_test": "nic.surf"}
ZZ["surgery"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["suzuki"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["swatch"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["swiss"] = {"_server": "whois.nic.swiss", "extend": "com", "_test": "nic.swiss"}
ZZ["sx"] = {"extend": "com", "_server": "whois.sx", "_test": "nic.sx"}  # whois.sx resolves on some resolvers only (1.1.1.1), 2026-12
ZZ["sydney"] = {"_server": "whois.nic.sydney", "extend": "com", "_test": "nic.sydney"}
ZZ["sy"] = {"extend": "com", "_server": "whois.tld.sy", "_test": "tld.sy"}
ZZ["systems"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["tab"] = {"_server": "whois.nic.tab", "extend": "com", "_test": "nic.tab"}
ZZ["taipei"] = {"_server": "whois.nic.taipei", "extend": "com", "_test": "nic.taipei"}
ZZ["talk"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["taobao"] = {"_server": "whois.nic.taobao", "extend": "com", "_test": "nic.taobao"}
ZZ["tatamotors"] = {"_server": "whois.nic.tatamotors", "extend": "com", "_test": "nic.tatamotors"}
ZZ["tatar"] = {"_server": "whois.nic.tatar", "extend": "com", "_test": "nic.tatar"}
ZZ["tattoo"] = {"extend": "_uniregistry", "_server": "whois.nic.tattoo", "_test": "nic.tattoo"}
ZZ["tax"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["taxi"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["tci"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["tdk"] = {"_server": "whois.nic.tdk", "extend": "com", "_test": "nic.tdk"}
ZZ["td"] = {"_server": "whois.nic.td", "extend": "ac", "registrant_country": R(r"Registrant Country:\s+(.+)"), "_test": "nic.td"}
ZZ["team"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["tech"] = {"extend": "_centralnic", "_server": "whois.nic.tech", "_test": "nic.tech"}
ZZ["technology"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["temasek"] = {"_server": "whois.nic.temasek", "extend": "com"}
ZZ["tennis"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["teva"] = {"_server": "whois.nic.teva", "extend": "com", "_test": "nic.teva"}
ZZ["tf"] = {"extend": "re", "_server": "whois.nic.tf", "_test": "nic.tf"}
ZZ["thd"] = {"_server": "whois.nic.thd", "extend": "com", "_test": "nic.thd"}
ZZ["theater"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["theatre"] = {"extend": "_centralnic", "_server": "whois.nic.theatre"}
ZZ["th"] = {"_server": "whois.thnic.co.th", "extend": "co.th", "_test": "thnic.co.th"}
ZZ["tiaa"] = {"_server": "whois.nic.tiaa", "extend": "com", "_test": "nic.tiaa"}
ZZ["tickets"] = {"extend": "_centralnic", "_server": "whois.nic.tickets"}
ZZ["tienda"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["tips"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["tires"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["tirol"] = {"_server": "whois.nic.tirol", "extend": "com", "_test": "nic.tirol"}
ZZ["tl"] = {"extend": "com"}
ZZ["tmall"] = {"_server": "whois.nic.tmall", "extend": "com", "_test": "nic.tmall"}
ZZ["today"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["tokyo"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["tools"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["top"] = {"extend": "com"}
ZZ["toray"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["toshiba"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["total"] = {"_server": "whois.nic.total", "extend": "com", "_test": "nic.total"}
ZZ["tours"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["town"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["toyota"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["toys"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["trade"] = {"extend": "amsterdam", "_server": "whois.nic.trade"}
ZZ["trading"] = {"_privateRegistry": True}  # whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["training"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["travelersinsurance"] = {"_server": "whois.nic.travelersinsurance", "extend": "com"}
ZZ["travelers"] = {"_server": "whois.nic.travelers", "extend": "com"}
ZZ["travel"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["trust"] = {"_server": "whois.registry.click", "extend": "com", "_test": "nic.trust"}
ZZ["trv"] = {"_server": "whois.nic.trv", "extend": "com"}
ZZ["tube"] = {"extend": "com", "_server": "whois.nic.tube", "_test": "nic.tube"}
ZZ["tui"] = {"_server": "whois.nic.tui", "extend": "com", "_test": "nic.tui"}
ZZ["tunes"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["tushu"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["tvs"] = {"_server": "whois.nic.tvs", "extend": "com", "_test": "nic.tvs"}
ZZ["ubank"] = {"_server": "whois.nic.ubank", "extend": "com", "_test": "nic.ubank"}
ZZ["ubs"] = {"_server": "whois.nic.ubs", "extend": "com", "_test": "nic.ubs"}
ZZ["unicom"] = {"_server": "whois.nic.unicom", "extend": "com", "_test": "nic.unicom"}
ZZ["university"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["uno"] = {"extend": "_centralnic", "_server": "whois.nic.uno", "_test": "nic.uno"}
ZZ["uol"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["ups"] = {"_server": "whois.nic.ups", "extend": "com", "_test": "nic.ups"}
ZZ["us"] = {"extend": "name"}
ZZ["vacations"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["vana"] = {"_server": "whois.registry.click", "extend": "com", "_test": "nic.vana"}
ZZ["vanguard"] = {"_server": "whois.nic.vanguard", "extend": "com", "_test": "nic.vanguard"}
ZZ["vc"] = {"extend": "com"}
ZZ["vegas"] = {"_server": "whois.nic.vegas", "extend": "com", "_test": "nic.vegas"}
ZZ["ventures"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["verisign"] = {"_server": "whois.nic.verisign", "extend": "com", "_test": "nic.verisign"}
ZZ["vermögensberater"] = {"_server": "whois.nic.xn--vermgensberater-ctb", "extend": "xn--vermgensberater-ctb"}
ZZ["vermögensberatung"] = {"_server": "whois.nic.xn--vermgensberatung-pwb", "extend": "xn--vermgensberatung-pwb"}
ZZ["versicherung"] = {"_privateRegistry": True}  # whois empty answer, rdap only (iana), 2026-12
ZZ["vet"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["vg"] = {"_server": "whois.nic.vg", "extend": "com", "_test": "nic.vg"}
ZZ["viajes"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["video"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["vig"] = {"_server": "whois.nic.vig", "extend": "com", "_test": "nic.vig"}
ZZ["viking"] = {"_server": "whois.nic.viking", "extend": "com"}
ZZ["villas"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["vin"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["vip"] = {"_server": "whois.nic.vip", "extend": "com", "updated_date": None, "_test": "nic.vip"}
ZZ["virgin"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["visa"] = {"_server": "whois.nic.visa", "extend": "com", "_test": "nic.visa"}
ZZ["vision"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["viva"] = {"_server": "whois.nic.viva", "extend": "com", "_test": "nic.viva"}
ZZ["vlaanderen"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.vlaanderen gone, 2026-12
ZZ["vodka"] = {"_server": "whois.nic.vodka", "extend": "com", "_test": "nic.vodka"}
ZZ["volvo"] = {"_server": "whois.nic.volvo", "extend": "com", "_test": "nic.volvo"}
ZZ["vote"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.vote gone, 2026-12
ZZ["voting"] = {"_server": "whois.nic.voting", "extend": "com", "_test": "nic.voting"}
ZZ["voto"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.voto gone, 2026-12
ZZ["voyage"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["wales"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.wales gone, 2026-12
ZZ["walmart"] = {"_server": "whois.nic.walmart", "extend": "com", "_test": "nic.walmart"}
ZZ["walter"] = {"_server": "whois.nic.walter", "extend": "com", "_test": "nic.walter"}
ZZ["wang"] = {"extend": "_gtldKnet", "_server": "whois.gtld.zdns.cn", "_test": "nic.wang"}
ZZ["wanggou"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["watches"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.watches gone, 2026-12
ZZ["watch"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["webcam"] = {"extend": "com", "_server": "whois.nic.webcam", "_test": "nic.webcam"}
ZZ["weber"] = {"_server": "whois.nic.weber", "extend": "com", "_test": "nic.weber"}
ZZ["website"] = {"extend": "_centralnic", "_server": "whois.nic.website", "_test": "nic.website"}
ZZ["web.ve"] = {"extend": "ve"}
ZZ["web.za"] = {"extend": "za", "_server": "web-whois.registry.net.za"}
ZZ["wedding"] = {"_server": "whois.nic.wedding", "extend": "com", "_test": "nic.wedding"}
ZZ["wed"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["weibo"] = {"_server": "whois.nic.weibo", "extend": "com", "_test": "nic.weibo"}
ZZ["weir"] = {"_server": "whois.nic.weir", "_test": "nic.weir", "extend": "com"}
ZZ["whoswho"] = {"_server": "whois.nic.whoswho", "extend": "com", "_test": "nic.whoswho"}
ZZ["wien"] = {"_server": "whois.nic.wien", "extend": "com", "_test": "nic.wien"}
ZZ["wine"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["win"] = {"_server": "whois.nic.win", "extend": "com", "_test": "nic.win"}
ZZ["wme"] = {"_server": "whois.nic.wme", "extend": "com", "_test": "nic.wme"}
ZZ["woodside"] = {"_server": "whois.nic.woodside", "extend": "com", "_test": "nic.woodside"}
ZZ["works"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["world"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["wow"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["wtc"] = {"_server": "whois.nic.wtc", "extend": "com", "_test": "nic.wtc"}
ZZ["wtf"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["xerox"] = {"_server": "whois.nic.xerox", "extend": "com", "_test": "nic.xerox"}
ZZ["xin"] = {"extend": "com", "_server": "whois.nic.xin", "_test": "nic.xin"}
ZZ["xn--11b4c3d"] = {"_server": "whois.nic.xn--11b4c3d", "extend": "com", "_test": "nic.xn--11b4c3d"}
ZZ["xn--1ck2e1b"] = {"_server": "whois.nic.xn--1ck2e1b", "_test": "nic.xn--1ck2e1b", "extend": "com"}
ZZ["xn--1qqw23a"] = {"_server": "whois.ngtld.cn", "extend": "com"}
ZZ["xn--30rr7y"] = {"_server": "whois.gtld.zdns.cn", "extend": "com", "_test": None}
ZZ["xn--3bst00m"] = {"_server": "whois.gtld.zdns.cn", "extend": "com", "_test": None}
ZZ["xn--3ds443g"] = {"extend": "_teleinfo", "_server": "whois.teleinfo.cn"}
ZZ["xn--3e0b707e"] = {"_server": "whois.kr", "extend": "kr"}
ZZ["xn--3pxu8k"] = {"_server": "whois.nic.xn--3pxu8k", "extend": "com", "_test": "nic.xn--3pxu8k"}
ZZ["xn--42c2d9a"] = {"_server": "whois.nic.xn--42c2d9a", "extend": "com", "_test": "nic.xn--42c2d9a"}
ZZ["xn--45q11c"] = {"extend": "_gtldKnet", "_server": "whois.gtld.zdns.cn", "_test": None}
ZZ["xn--4gbrim"] = {"_server": "whois.nic.xn--4gbrim", "extend": "com", "_test": "nic.xn--4gbrim"}
ZZ["xn--55qx5d"] = {"_server": "whois.ngtld.cn", "extend": "com"}
ZZ["xn--5su34j936bgsg"] = {"_server": "whois.nic.xn--5su34j936bgsg", "extend": "com", "_test": "nic.xn--5su34j936bgsg"}
ZZ["xn--5tzm5g"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.xn--5tzm5g gone, 2026-12
ZZ["xn--6frz82g"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.xn--6frz82g gone, 2026-12
ZZ["xn--6qq986b3xl"] = {"_server": "whois.gtld.zdns.cn", "extend": "com", "_test": None}
ZZ["xn--80adxhks"] = {"_server": "whois.nic.xn--80adxhks", "extend": "com", "_test": "nic.xn--80adxhks"}
ZZ["xn--80aqecdr1a"] = {"_server": "whois.nic.xn--80aqecdr1a", "extend": "com", "_test": "nic.xn--80aqecdr1a"}
ZZ["xn--80asehdb"] = {"_server": "whois.nic.xn--80asehdb", "extend": "com", "_test": "nic.xn--80asehdb"}
ZZ["xn--80aswg"] = {"_server": "whois.nic.xn--80aswg", "extend": "com", "_test": "nic.xn--80aswg"}
ZZ["xn--8y0a063a"] = {"_server": "whois.nic.xn--8y0a063a", "extend": "com", "_test": "nic.xn--8y0a063a"}
ZZ["xn--9dbq2a"] = {"_server": "whois.nic.xn--9dbq2a", "extend": "com", "_test": "nic.xn--9dbq2a"}
ZZ["xn--9et52u"] = {"_server": "whois.gtld.zdns.cn", "extend": "com", "_test": None}
ZZ["xn--9krt00a"] = {"_server": "whois.nic.xn--9krt00a", "extend": "com", "_test": "nic.xn--9krt00a"}
ZZ["xn--b4w605ferd"] = {"_server": "whois.nic.xn--b4w605ferd", "extend": "com"}
ZZ["xn--bck1b9a5dre4c"] = {"_server": "whois.nic.xn--bck1b9a5dre4c", "_test": "nic.xn--bck1b9a5dre4c", "extend": "com"}
ZZ["xn--c1avg"] = {"_server": "whois.nic.xn--c1avg", "extend": "com", "_test": "nic.xn--c1avg"}
ZZ["xn--c2br7g"] = {"_server": "whois.nic.xn--c2br7g", "extend": "com", "_test": "nic.xn--c2br7g"}
ZZ["xn--cck2b3b"] = {"_server": "whois.nic.xn--cck2b3b", "_test": "nic.xn--cck2b3b", "extend": "com"}
ZZ["xn--cckwcxetd"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["xn--cg4bki"] = {"_server": "whois.kr", "extend": "kr"}
ZZ["xn--czrs0t"] = {"_privateRegistry": True}  # whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["xn--czru2d"] = {"extend": "_gtldKnet", "_server": "whois.gtld.zdns.cn", "_test": None}
ZZ["xn--d1alf"] = {"_server": "whois.marnet.mk", "extend": "mk"}
ZZ["xn--e1a4c"] = {"_server": "whois.eu", "extend": "eu"}
ZZ["xn--eckvdtc9d"] = {"_server": "whois.nic.xn--eckvdtc9d", "_test": "nic.xn--eckvdtc9d", "extend": "com"}
ZZ["xn--efvy88h"] = {"_server": "whois.gtld.zdns.cn", "extend": "com", "_test": "nic.xn--efvy88h"}
ZZ["xn--fct429k"] = {"_server": "whois.nic.xn--fct429k", "_test": "nic.xn--fct429k", "extend": "com"}
ZZ["xn--fhbei"] = {"_server": "whois.nic.xn--fhbei", "extend": "com", "_test": "nic.xn--fhbei"}
ZZ["xn--fiq228c5hs"] = {"extend": "_teleinfo", "_server": "whois.teleinfo.cn"}
ZZ["xn--fiq64b"] = {"_server": "whois.gtld.zdns.cn", "extend": "com", "_test": None}
ZZ["xn--fiqs8s"] = {"_server": "whois.cnnic.cn", "extend": "com"}
ZZ["xn--fiqz9s"] = {"_server": "whois.cnnic.cn", "extend": "com"}
ZZ["xn--fjq720a"] = {"_privateRegistry": True}  # whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["xn--flw351e"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["xn--fzys8d69uvgm"] = {"_server": "whois.nic.xn--fzys8d69uvgm", "extend": "com", "_test": "nic.xn--fzys8d69uvgm"}
ZZ["xn--g2xx48c"] = {"_server": "whois.nic.xn--g2xx48c", "_test": "nic.xn--g2xx48c", "extend": "com"}
ZZ["xn--gckr3f0f"] = {"_server": "whois.nic.xn--gckr3f0f", "_test": "nic.xn--gckr3f0f", "extend": "com"}
ZZ["xn--gk3at1e"] = {"_server": "whois.nic.xn--gk3at1e", "_test": "nic.xn--gk3at1e", "extend": "com"}
ZZ["xn--h2brj9c8c"] = {"_server": "whois.nixiregistry.in", "extend": "com"}
ZZ["xn--h2brj9c"] = {"_server": "whois.nixiregistry.in", "extend": "com"}
ZZ["xn--hxt814e"] = {"extend": "_gtldKnet", "_server": "whois.gtld.zdns.cn", "_test": None}
ZZ["xn--i1b6b1a6a2e"] = {"_server": "whois.nic.xn--i1b6b1a6a2e", "extend": "com", "_test": "nic.xn--i1b6b1a6a2e"}
ZZ["xn--io0a7i"] = {"_server": "whois.ngtld.cn", "extend": "com"}
ZZ["xn--j1aef"] = {"_server": "whois.nic.xn--j1aef", "extend": "com", "_test": "nic.xn--j1aef"}
ZZ["xn--j6w193g"] = {"_server": "whois.hkirc.hk", "extend": "hk", "_test": "hkirc.hk"}
ZZ["xn--jlq480n2rg"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["xn--jvr189m"] = {"_server": "whois.nic.xn--jvr189m", "_test": "nic.xn--jvr189m", "extend": "com"}
ZZ["xn--kcrx77d1x4a"] = {"_server": "whois.nic.xn--kcrx77d1x4a", "extend": "com", "_test": "nic.xn--kcrx77d1x4a"}
ZZ["xn--kprw13d"] = {"extend": "tw", "_test": "google.xn--kprw13d"}
ZZ["xn--kpry57d"] = {"extend": "tw", "_test": "google.xn--kpry57d"}
ZZ["xn--kput3i"] = {"_server": "whois.nic.xn--kput3i", "extend": "com", "_test": "nic.xn--kput3i"}
ZZ["xn--l1acc"] = {"_server": "whois.mn", "_test": "whois.mn", "extend": "mn"}
ZZ["xn--mgb9awbf"] = {"_server": "whois.registry.om", "extend": "om"}
ZZ["xn--mgba7c0bbn0a"] = {"_server": "whois.nic.xn--mgba7c0bbn0a", "extend": "com", "_test": "nic.xn--mgba7c0bbn0a"}
ZZ["xn--mgbab2bd"] = {"_server": "whois.nic.xn--mgbab2bd", "extend": "com", "_test": "nic.xn--mgbab2bd"}
ZZ["xn--mgbah1a3hjkrd"] = {"_server": "whois.nic.mr", "extend": "mr"}
ZZ["xn--mgbbh1a71e"] = {"_server": "whois.nixiregistry.in", "extend": "com"}
ZZ["xn--mgbbh1a"] = {"_server": "whois.nixiregistry.in", "extend": "com"}
ZZ["xn--mgbca7dzdo"] = {"_server": "whois.nic.xn--mgbca7dzdo", "extend": "com", "_test": "nic.xn--mgbca7dzdo"}
ZZ["xn--mgbgu82a"] = {"_server": "whois.nixiregistry.in", "extend": "com"}
ZZ["xn--mgbi4ecexp"] = {"_server": "whois.nic.xn--mgbi4ecexp", "extend": "com", "_test": "nic.xn--mgbi4ecexp"}
ZZ["xn--mgbt3dhd"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["xn--mix891f"] = {"_server": "whois.monic.mo", "extend": "mo"}
ZZ["xn--mk1bu44c"] = {"_server": "whois.nic.xn--mk1bu44c", "extend": "com", "_test": "nic.xn--mk1bu44c"}
ZZ["xn--mxtq1m"] = {"_server": "whois.nic.xn--mxtq1m", "extend": "com", "_test": "nic.xn--mxtq1m"}
ZZ["xn--ngbc5azd"] = {"_server": "whois.nic.xn--ngbc5azd", "extend": "com", "_test": "nic.xn--ngbc5azd"}
ZZ["xn--ngbe9e0a"] = {"_server": "whois.nic.xn--ngbe9e0a", "extend": "com", "_test": "nic.xn--ngbe9e0a"}
ZZ["xn--ngbrx"] = {"_server": "whois.nic.xn--ngbrx", "extend": "com", "_test": "nic.xn--ngbrx"}
ZZ["xn--nqv7fs00ema"] = {"_server": "whois.nic.xn--nqv7fs00ema", "extend": "com", "_test": "nic.xn--nqv7fs00ema"}
ZZ["xn--nqv7f"] = {"_server": "whois.nic.xn--nqv7f", "extend": "com", "_test": "nic.xn--nqv7f"}
ZZ["xn--o3cw4h"] = {"_server": "whois.thnic.co.th", "extend": "co.th"}
ZZ["xn--ogbpf8fl"] = {"_server": "whois.tld.sy", "extend": "sy", "_test": "tld.sy"}
ZZ["xn--p1acf"] = {"extend": "com"}
ZZ["xn--p1ai"] = {"extend": "ru"}

ZZ["xn--pssy2u"] = {"_server": "whois.nic.xn--pssy2u", "extend": "com", "_test": "nic.xn--pssy2u"}
ZZ["xn--q9jyb4c"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["xn--qcka1pmc"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["xn--qxa6a"] = {"_server": "whois.eu", "extend": "eu"}
ZZ["xn--rovu88b"] = {"_server": "whois.nic.xn--rovu88b", "_test": "nic.xn--rovu88b", "extend": "com"}
ZZ["xn--ses554g"] = {"_server": "whois.nic.xn--ses554g", "extend": "com", "_test": "nic.xn--ses554g"}
ZZ["xn--t60b56a"] = {"_server": "whois.nic.xn--t60b56a", "extend": "com", "_test": "nic.xn--t60b56a"}
ZZ["xn--tckwe"] = {"_server": "whois.nic.xn--tckwe", "extend": "com", "_test": "nic.xn--tckwe"}
ZZ["xn--tiq49xqyj"] = {"_server": "whois.nic.xn--tiq49xqyj", "extend": "com", "_test": "nic.xn--tiq49xqyj"}
ZZ["xn--unup4y"] = {"_privateRegistry": True}  # whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["xn--vermgensberater-ctb"] = {"_server": "whois.nic.xn--vermgensberater-ctb", "extend": "com", "_test": "nic.xn--vermgensberater-ctb"}
ZZ["xn--vermgensberatung-pwb"] = {"_server": "whois.nic.xn--vermgensberatung-pwb", "extend": "com", "_test": "nic.xn--vermgensberatung-pwb"}
ZZ["xn--vhquv"] = {"_privateRegistry": True}  # whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["xn--vuq861b"] = {"extend": "_teleinfo", "_server": "whois.teleinfo.cn"}
ZZ["xn--w4r85el8fhu5dnra"] = {"_server": "whois.nic.xn--w4r85el8fhu5dnra", "extend": "com", "_test": "nic.xn--w4r85el8fhu5dnra"}
ZZ["xn--w4rs40l"] = {"_server": "whois.nic.xn--w4rs40l", "extend": "com", "_test": "nic.xn--w4rs40l"}
ZZ["xn--wgbl6a"] = {"_server": "whois.registry.qa", "extend": "qa", "_test": "registry.qa"}
ZZ["xn--xhq521b"] = {"_server": "whois.ngtld.cn", "extend": "com"}
ZZ["xn--yfro4i67o"] = {"_server": "whois.sgnic.sg", "extend": "sg"}
ZZ["xxx"] = {"_server": "whois.nic.xxx", "extend": "com", "_test": "nic.xxx"}
ZZ["xyz"] = {"extend": "_centralnic", "_server": "whois.nic.xyz", "_test": "nic.xyz"}
ZZ["yachts"] = {"extend": "_centralnic", "_server": "whois.nic.yachts"}
ZZ["yamaxun"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["ye"] = {"extend": "com", "_server": "whois.y.net.ye", "_test": "net.ye"}
ZZ["yodobashi"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["yoga"] = {"_server": "whois.nic.yoga", "extend": "com", "_test": "nic.yoga"}
ZZ["yokohama"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["you"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["youtube"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["yt"] = {"extend": "re", "_server": "whois.nic.yt", "_test": "nic.yt"}
ZZ["yun"] = {"extend": "_teleinfo", "_server": "whois.teleinfo.cn"}
ZZ["za"] = {"_server": "whois.nic.za", "extend": "com"}

ZZ["zappos"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["zara"] = {"_privateRegistry": True}  # whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["zip"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.zip gone, 2026-12
ZZ["zm"] = {"extend": "com"}
ZZ["zone"] = {"_privateRegistry": True}  # donuts: whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["zuerich"] = {"extend": "_centralnic", "_server": "whois.nic.zuerich"}

ZZ["онлайн"] = {"extend": "com"}
ZZ["рус"] = {"extend": "com"}
ZZ["рф"] = {"extend": "ru"}

ZZ["орг"] = {"_server": "whois.nic.xn--c1avg", "extend": "xn--c1avg"}
ZZ["ευ"] = {"_server": "whois.eu", "extend": "eu"}
ZZ["ею"] = {"_server": "whois.eu", "extend": "eu"}
ZZ["католик"] = {"_server": "whois.nic.xn--80aqecdr1a", "extend": "xn--80aqecdr1a"}
ZZ["ком"] = {"_server": "whois.nic.xn--j1aef", "extend": "xn--j1aef"}
ZZ["мкд"] = {"_server": "whois.marnet.mk", "extend": "mk"}
ZZ["мон"] = {"_server": "whois.mn", "extend": "xn--l1acc"}  # whois.mn ['xn--l1acc']
ZZ["москва"] = {"_server": "whois.nic.xn--80adxhks", "extend": "xn--80adxhks"}
ZZ["aaa"] = {"_server": "whois.nic.aaa", "extend": "com"}
ZZ["accenture"] = {"_server": "whois.nic.accenture", "extend": "com"}
ZZ["ad"] = {"_server": "whois.nic.ad", "extend": "com"}
ZZ["arpa"] = {"_server": "whois.iana.org", "_test": "iana.org", "extend": "com"}
ZZ["baseball"] = {"_server": "whois.nic.baseball", "extend": "com"}
ZZ["bharti"] = {"_server": "whois.nic.bharti", "extend": "com"}
ZZ["bh"] = {"_server": "whois.bhregistry.bh", "extend": "com", "_test": "register.bh"}  # IANA 2026-09-28
ZZ["xn--mgbcpq6gpa1a"] = {"_server": "whois.bhregistry.bh", "extend": "com"}  # البحرين, IANA 2026-09-28
# IANA 2026-08-17; answer format not verified (port 43 timed out from the test host on 2026-12-18)
ZZ["jo"] = {"_server": "whois.nic.net.jo", "extend": "com", "_test": "dns.jo"}
ZZ["bloomberg"] = {"_server": "whois.nic.bloomberg", "extend": "com"}
ZZ["bm"] = {"_server": "whois.nic.bm", "extend": "com"}
ZZ["ch"] = {"_server": "whois.nic.ch", "extend": "com"}
ZZ["citadel"] = {"_server": "whois.nic.citadel", "extend": "com"}
ZZ["coupon"] = {"_server": "whois.nic.coupon", "extend": "com"}
ZZ["cv"] = {"_server": "whois.nic.cv", "extend": "com"}
ZZ["discover"] = {"_server": "whois.nic.discover", "extend": "com"}
ZZ["dz"] = {"_server": "whois.nic.dz", "extend": "com"}
ZZ["ec"] = {"_server": "whois.nic.ec", "extend": "com"}
ZZ["es"] = {"_server": "whois.nic.es", "extend": "com"}
ZZ["food"] = {"_server": "whois.registry.click", "extend": "com", "_test": "nic.food"}
ZZ["gh"] = {"_server": "whois.nic.gh", "extend": "com"}
ZZ["gn"] = {"_server": "whois.ande.gov.gn", "extend": "com"}
ZZ["grocery"] = {"_server": "whois.nic.grocery", "extend": "com"}
ZZ["hotels"] = {"_server": "whois.nic.hotels", "extend": "com"}
ZZ["hu"] = {"_server": "whois.nic.hu", "extend": "com"}
ZZ["jprs"] = {"_server": "whois.nic.jprs", "extend": "com"}
ZZ["lifeinsurance"] = {"_server": "whois.nic.lifeinsurance", "extend": "com"}
ZZ["li"] = {"_server": "whois.nic.li", "extend": "com"}
ZZ["living"] = {"_server": "whois.registry.click", "extend": "com", "_test": "nic.living"}
ZZ["maif"] = {"_server": "whois.nic.maif", "extend": "com"}
ZZ["merckmsd"] = {"_server": "whois.nic.merckmsd", "extend": "com"}
ZZ["merck"] = {"_server": "whois.nic.merck", "extend": "com"}
ZZ["moto"] = {"_server": "whois.nic.moto", "extend": "com"}
ZZ["msd"] = {"_server": "whois.nic.msd", "extend": "com"}
ZZ["ms"] = {"_server": "whois.nic.ms", "extend": "com"}
ZZ["my"] = {"_server": "whois.mynic.my", "extend": "com"}
ZZ["ntt"] = {"_server": "whois.nic.ntt", "extend": "com"}
ZZ["open"] = {"_server": "whois.nic.open", "extend": "com"}
ZZ["pg"] = {"_server": "whois.nic.pg", "extend": "com"}
ZZ["pictet"] = {"_server": "whois.nic.pictet", "extend": "com"}
ZZ["ping"] = {"_server": "whois.nic.ping", "extend": "com"}
ZZ["pk"] = {"_server": "whois.pknic.net.pk", "extend": "com"}
ZZ["sakura"] = {"_server": "whois.nic.sakura", "extend": "com"}
ZZ["sener"] = {"_server": "whois.nic.rwe", "extend": "com"}
ZZ["song"] = {"_server": "whois.nic.song", "extend": "com"}
ZZ["sr"] = {"_server": "whois.sr", "extend": "com"}
ZZ["tk"] = {"_server": "whois.dot.tk", "extend": "com"}
ZZ["to"] = {"_server": "whois.tonicregistry.to", "extend": "com"}
ZZ["tr"] = {"_server": "whois.trabis.gov.tr", "extend": "com"}
ZZ["uy"] = {"_server": "whois.nic.org.uy", "extend": "com"}
ZZ["vi"] = {"_server": "virgil.nic.vi", "extend": "com"}  # [Unable to connect to remote host]
ZZ["vu"] = {"_server": "whois.dnrs.vu", "extend": "com"}
ZZ["xn--2scrj9c"] = {"_server": "whois.nixiregistry.in", "_test": "nixiregistry.in", "extend": "in"}
ZZ["xn--3hcrj9c"] = {"_server": "whois.nixiregistry.in", "_test": "nixiregistry.in", "extend": "in"}
ZZ["xn--45br5cyl"] = {"_server": "whois.nixiregistry.in", "_test": "nixiregistry.in", "extend": "in"}
ZZ["xn--45brj9c"] = {"_server": "whois.nixiregistry.in", "_test": "nixiregistry.in", "extend": "in"}
ZZ["xn--4dbrk0ce"] = {"_server": "whois.isoc.org.il", "_test": "isoc.org.il", "extend": "com"}
ZZ["xn--55qw42g"] = {"_server": "whois.conac.cn", "_test": "conac.cn", "extend": "com"}
ZZ["xn--80ao21a"] = {"_server": "whois.nic.kz", "_test": "nic.kz", "extend": "kz"}
ZZ["xn--90a3ac"] = {"_server": "whois.rnids.rs", "_test": "rnids.rs", "extend": "com"}
ZZ["xn--90ae"] = {"_server": "whois.imena.bg", "_test": "imena.bg", "extend": "com"}
ZZ["xn--90ais"] = {"_server": "whois.cctld.by", "_test": "cctld.by", "extend": "com"}
ZZ["xn--clchc0ea0b2g2a9gcd"] = {"_server": "whois.ta.sgnic.sg", "_test": "ta.sgnic.sg", "extend": "sg"}
ZZ["xn--d1acj3b"] = {"_server": "whois.nic.xn--d1acj3b", "_test": "nic.xn--d1acj3b", "extend": "com"}
ZZ["xn--fpcrj9c3d"] = {"_server": "whois.nixiregistry.in", "_test": "nixiregistry.in", "extend": "in"}
ZZ["xn--gecrj9c"] = {"_server": "whois.nixiregistry.in", "_test": "nixiregistry.in", "extend": "in"}
ZZ["xn--h2breg3eve"] = {"_server": "whois.nixiregistry.in", "_test": "nixiregistry.in", "extend": "in"}
ZZ["xn--j1amh"] = {"_server": "whois.dotukr.com", "_test": "dotukr.com", "extend": "com"}
ZZ["xn--lgbbat1ad8j"] = {"_server": "whois.nic.dz", "_test": "nic.dz", "extend": "com"}
ZZ["xn--mgba3a4f16a"] = {"_server": "whois.nic.ir", "_test": "nic.ir", "extend": "com"}
ZZ["xn--mgbaam7a8h"] = {"_server": "whois.aeda.net.ae", "_test": "aeda.net.ae", "extend": "com"}
ZZ["xn--mgberp4a5d4ar"] = {"_server": "whois.nic.net.sa", "_test": "nic.net.sa", "extend": "com"}
ZZ["xn--mgbtx2b"] = {"_privateRegistry": True}  # whois.cmc.iq NXDOMAIN (also at iana), no rdap, 2026-12
ZZ["xn--mgbx4cd0ab"] = {"_server": "whois.mynic.my", "_test": "mynic.my", "extend": "com"}
ZZ["xn--pgbs0dh"] = {"_server": "whois.ati.tn", "_test": "ati.tn", "extend": "tn"}
ZZ["xn--q7ce6a"] = {"_server": "whois.nic.la", "_test": "nic.la", "extend": "com"}
ZZ["xn--rvc1e0am3e"] = {"_server": "whois.nixiregistry.in", "_test": "nixiregistry.in", "extend": "in"}
ZZ["xn--s9brj9c"] = {"_server": "whois.nixiregistry.in", "_test": "nixiregistry.in", "extend": "in"}
ZZ["xn--xkc2dl3a5ee0h"] = {"_server": "whois.nixiregistry.in", "_test": "nixiregistry.in", "extend": "in"}
ZZ["xn--y9a3aq"] = {"_server": "whois.amnic.net", "_test": "amnic.net", "extend": "com"}
ZZ["xn--ygbi2ammx"] = {"_server": "whois.pnina.ps", "_test": "pnina.ps", "extend": "com"}
ZZ["xn--zfr164b"] = {"_server": "whois.conac.cn", "_test": "conac.cn", "extend": "com"}
ZZ["yahoo"] = {"_server": "whois.nic.yahoo", "extend": "com"}
ZZ["yandex"] = {"_server": "whois.nic.yandex", "extend": "com"}
ZZ["zero"] = {"_server": "whois.nic.zero", "extend": "com"}
ZZ["бг"] = {"_server": "whois.imena.bg", "extend": "xn--90ae"}  # whois.imena.bg ['xn--90ae']
ZZ["бел"] = {"_server": "whois.cctld.by", "extend": "xn--90ais"}  # whois.cctld.by ['xn--90ais']
ZZ["дети"] = {"_server": "whois.nic.xn--d1acj3b", "extend": "xn--d1acj3b"}  # whois.nic.xn--d1acj3b ['xn--d1acj3b']
ZZ["қаз"] = {"_server": "whois.nic.kz", "extend": "xn--80ao21a"}  # whois.nic.kz ['xn--80ao21a']
ZZ["сайт"] = {"_server": "whois.nic.xn--80aswg", "extend": "xn--80aswg"}
ZZ["срб"] = {"_server": "whois.rnids.rs", "extend": "xn--90a3ac"}  # whois.rnids.rs ['xn--90a3ac']
ZZ["укр"] = {"_server": "whois.dotukr.com", "extend": "xn--j1amh"}  # whois.dotukr.com ['xn--j1amh']
ZZ["հայ"] = {"_server": "whois.amnic.net", "extend": "am"}  # whois.amnic.net ['am', 'xn--y9a3aq']
ZZ["ישראל"] = {"_server": "whois.isoc.org.il", "extend": "co.il"}  # whois.isoc.org.il ['co.il', 'xn--4dbrk0ce']
ZZ["קום"] = {"_server": "whois.nic.xn--9dbq2a", "extend": "xn--9dbq2a"}
ZZ["ابوظبي"] = {"_server": "whois.nic.xn--mgbca7dzdo", "extend": "xn--mgbca7dzdo"}
ZZ["الجزائر"] = {"_server": "whois.nic.dz", "extend": "xn--lgbbat1ad8j"}  # whois.nic.dz ['xn--lgbbat1ad8j']
ZZ["السعودية"] = {"_server": "whois.nic.net.sa", "extend": "xn--mgberp4a5d4ar"}  # whois.nic.net.sa ['xn--mgberp4a5d4ar']
ZZ["العليان"] = {"_server": "whois.nic.xn--mgba7c0bbn0a", "extend": "xn--mgba7c0bbn0a"}
ZZ["امارات"] = {"_server": "whois.aeda.net.ae", "extend": "ae"}  # whois.aeda.net.ae ['ae', 'xn--mgbaam7a8h']
ZZ["ایران"] = {"_server": "whois.nic.ir", "extend": "ir"}  # whois.nic.ir ['ir', 'xn--mgba3a4f16a']
ZZ["بارت"] = {"_server": "whois.nixiregistry.in", "extend": "com"}
ZZ["بازار"] = {"_server": "whois.nic.xn--mgbab2bd", "extend": "xn--mgbab2bd"}
ZZ["بھارت"] = {"_server": "whois.nixiregistry.in", "extend": "com"}
ZZ["بيتك"] = {"_server": "whois.nic.xn--ngbe9e0a", "extend": "xn--ngbe9e0a"}
ZZ["ڀارت"] = {"_server": "whois.nixiregistry.in", "extend": "com"}
ZZ["تونس"] = {"_server": "whois.ati.tn", "extend": "xn--pgbs0dh"}  # whois.ati.tn ['xn--pgbs0dh']
ZZ["سورية"] = {"_server": "whois.tld.sy", "extend": "sy"}
ZZ["شبكة"] = {"_server": "whois.nic.xn--ngbc5azd", "extend": "xn--ngbc5azd"}
ZZ["عراق"] = {"_privateRegistry": True}  # whois.cmc.iq NXDOMAIN (also at iana), no rdap, 2026-12
ZZ["عرب"] = {"_server": "whois.nic.xn--ngbrx", "extend": "xn--ngbrx"}
ZZ["عمان"] = {"_server": "whois.registry.om", "extend": "om"}
ZZ["فلسطين"] = {"_server": "whois.pnina.ps", "extend": "xn--ygbi2ammx"}  # whois.pnina.ps ['xn--ygbi2ammx']
ZZ["قطر"] = {"_server": "whois.registry.qa", "extend": "qa"}
ZZ["كاثوليك"] = {"_server": "whois.nic.xn--mgbi4ecexp", "extend": "xn--mgbi4ecexp"}
ZZ["كوم"] = {"_server": "whois.nic.xn--fhbei", "extend": "xn--fhbei"}
ZZ["مليسيا"] = {"_server": "whois.mynic.my", "extend": "xn--mgbx4cd0ab"}  # whois.mynic.my ['xn--mgbx4cd0ab']
ZZ["موريتانيا"] = {"_server": "whois.nic.mr", "extend": "mr"}
ZZ["موقع"] = {"_server": "whois.nic.xn--4gbrim", "extend": "xn--4gbrim"}
ZZ["همراه"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["คอม"] = {"_server": "whois.nic.xn--42c2d9a", "extend": "xn--42c2d9a"}
ZZ["ไทย"] = {"_server": "whois.thnic.co.th", "extend": "co.th"}
ZZ["ລາວ"] = {"_server": "whois.nic.la", "extend": "xn--q7ce6a"}  # whois.nic.la ['xn--q7ce6a']
ZZ["アマゾン"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["グーグル"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["クラウド"] = {"_server": "whois.nic.xn--gckr3f0f", "extend": "xn--gckr3f0f"}  # whois.nic.xn--gckr3f0f ['xn--gckr3f0f']
ZZ["コム"] = {"_server": "whois.nic.xn--tckwe", "extend": "xn--tckwe"}
ZZ["ストア"] = {"_server": "whois.nic.xn--cck2b3b", "extend": "xn--cck2b3b"}  # whois.nic.xn--cck2b3b ['xn--cck2b3b']
ZZ["セール"] = {"_server": "whois.nic.xn--1ck2e1b", "extend": "xn--1ck2e1b"}  # whois.nic.xn--1ck2e1b ['xn--1ck2e1b']
ZZ["ファッション"] = {"_server": "whois.nic.xn--bck1b9a5dre4c", "extend": "xn--bck1b9a5dre4c"}  # whois.nic.xn--bck1b9a5dre4c ['xn--bck1b9a5dre4c']
ZZ["ポイント"] = {"_server": "whois.nic.xn--eckvdtc9d", "extend": "xn--eckvdtc9d"}  # whois.nic.xn--eckvdtc9d ['xn--eckvdtc9d']
ZZ["みんな"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["中信"] = {"_server": "whois.gtld.zdns.cn", "extend": "com", "_test": None}
ZZ["中国"] = {"_server": "whois.cnnic.cn", "extend": "xn--fiqs8s"}
ZZ["中國"] = {"_server": "whois.cnnic.cn", "extend": "xn--fiqs8s"}
ZZ["中文网"] = {"extend": "_teleinfo", "_server": "whois.teleinfo.cn"}
ZZ["亚马逊"] = {"_privateRegistry": True}  # whois port 43 timeout / refused, rdap only (iana), 2026-12
ZZ["企业"] = {"_privateRegistry": True}  # whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["佛山"] = {"_server": "whois.ngtld.cn", "extend": "com"}
ZZ["信息"] = {"_server": "whois.teleinfo.cn", "extend": "_teleinfo"}
ZZ["八卦"] = {"extend": "_gtldKnet", "_server": "whois.gtld.zdns.cn", "_test": None}
ZZ["公司"] = {"_server": "whois.ngtld.cn", "extend": "com"}
ZZ["公益"] = {"_server": "whois.conac.cn", "extend": "xn--zfr164b"}  # whois.conac.cn ['xn--zfr164b', 'xn--55qw42g']
ZZ["台湾"] = {"_server": "whois.twnic.net.tw", "extend": "tw", "_test": "google.台湾"}
ZZ["台灣"] = {"_server": "whois.twnic.net.tw", "extend": "tw", "_test": "google.台灣"}
ZZ["商城"] = {"extend": "_gtldKnet", "_server": "whois.gtld.zdns.cn", "_test": None}
ZZ["商店"] = {"_privateRegistry": True}  # whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["嘉里"] = {"_server": "whois.nic.xn--w4rs40l", "extend": "xn--w4rs40l"}
ZZ["嘉里大酒店"] = {"_server": "whois.nic.xn--w4r85el8fhu5dnra", "extend": "xn--w4r85el8fhu5dnra"}
ZZ["在线"] = {"extend": "_teleinfo", "_server": "whois.teleinfo.cn"}
ZZ["大拿"] = {"_server": "whois.nic.xn--pssy2u", "extend": "xn--pssy2u"}
ZZ["天主教"] = {"_server": "whois.nic.xn--tiq49xqyj", "extend": "xn--tiq49xqyj"}
ZZ["娱乐"] = {"_privateRegistry": True}  # whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["家電"] = {"_server": "whois.nic.xn--fct429k", "extend": "xn--fct429k"}  # whois.nic.xn--fct429k ['xn--fct429k']
ZZ["广东"] = {"_server": "whois.ngtld.cn", "extend": "com"}
ZZ["微博"] = {"_server": "whois.nic.xn--9krt00a", "extend": "xn--9krt00a"}
ZZ["慈善"] = {"_server": "whois.gtld.zdns.cn", "extend": "com", "_test": None}
ZZ["我爱你"] = {"_server": "whois.gtld.zdns.cn", "extend": "com", "_test": None}
ZZ["手机"] = {"_server": "whois.nic.xn--kput3i", "extend": "xn--kput3i"}
ZZ["政务"] = {"_server": "whois.conac.cn", "extend": "xn--zfr164b"}  # whois.conac.cn ['xn--zfr164b', 'xn--55qw42g']
ZZ["政府"] = {"_server": "whois.nic.xn--mxtq1m", "extend": "xn--mxtq1m"}
ZZ["新加坡"] = {"_server": "whois.sgnic.sg", "extend": "sg"}
ZZ["新闻"] = {"_server": "whois.gtld.zdns.cn", "extend": "com", "_test": None}
ZZ["时尚"] = {"_server": "whois.gtld.zdns.cn", "extend": "com", "_test": None}
ZZ["書籍"] = {"_server": "whois.nic.xn--rovu88b", "extend": "xn--rovu88b"}  # whois.nic.xn--rovu88b ['xn--rovu88b']
ZZ["机构"] = {"_server": "whois.nic.xn--nqv7f", "extend": "xn--nqv7f"}
ZZ["淡马锡"] = {"_server": "whois.nic.xn--b4w605ferd", "extend": "com"}
ZZ["游戏"] = {"_privateRegistry": True}  # whois "TLD is not supported", rdap only (iana), 2026-12
ZZ["澳門"] = {"_server": "whois.monic.mo", "extend": "mo"}
ZZ["点看"] = {"_server": "whois.nic.xn--3pxu8k", "extend": "xn--3pxu8k"}
ZZ["移动"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.xn--6frz82g gone, 2026-12
ZZ["组织机构"] = {"_server": "whois.nic.xn--nqv7fs00ema", "extend": "xn--nqv7fs00ema"}
ZZ["网址"] = {"_server": "whois.gtld.knet.cn", "extend": "com", "_test": None}
ZZ["网店"] = {"extend": "_gtldKnet", "_server": "whois.gtld.zdns.cn", "_test": None}
ZZ["网站"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.xn--5tzm5g gone, 2026-12
ZZ["网络"] = {"_server": "whois.ngtld.cn", "extend": "com", "_test": "ngtld.cn"}
ZZ["联通"] = {"_server": "whois.nic.xn--8y0a063a", "extend": "com", "_test": None}
ZZ["谷歌"] = {"_privateRegistry": True}  # no whois in iana (rdap only), whois.nic.google gone, 2026-12
ZZ["购物"] = {"_server": "whois.nic.xn--g2xx48c", "extend": "xn--g2xx48c"}  # whois.nic.xn--g2xx48c ['xn--g2xx48c']
ZZ["通販"] = {"_server": "whois.nic.xn--gk3at1e", "extend": "xn--gk3at1e"}  # whois.nic.xn--gk3at1e ['xn--gk3at1e']
ZZ["集团"] = {"_server": "whois.gtld.zdns.cn", "extend": "com", "_test": None}
ZZ["電訊盈科"] = {"_server": "whois.nic.xn--fzys8d69uvgm", "extend": "xn--fzys8d69uvgm"}
ZZ["飞利浦"] = {"_server": "whois.nic.xn--kcrx77d1x4a", "extend": "xn--kcrx77d1x4a"}
ZZ["食品"] = {"_server": "whois.nic.xn--jvr189m", "extend": "xn--jvr189m"}  # whois.nic.xn--jvr189m ['xn--jvr189m']
ZZ["香格里拉"] = {"_server": "whois.nic.xn--5su34j936bgsg", "extend": "xn--5su34j936bgsg", "_test": "nic.xn--5su34j936bgsg"}
ZZ["香港"] = {"_server": "whois.hkirc.hk", "extend": "hk", "_test": "hkirc.hk"}


ZZ["able"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["aetna"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["aig"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["al"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["americanexpress"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["amex"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["amica"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["analytics"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["ao"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["aq"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["aramco"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["athleta"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["axa"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["az"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["azure"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["banamex"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["ba"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["bb"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["bd"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["bing"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["booking"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["bs"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["bt"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["bv"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["bz"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["calvinklein"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["caravan"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["cbn"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["cbre"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["cg"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["chase"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["cisco"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["citic"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["citi"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["ck"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["cu"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["cw"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["cy"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["dell"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["dhl"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["dj"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["dupont"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["eg"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["er"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["farmers"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["ferrero"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["fk"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["flickr"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["flir"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["ford"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["frontier"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["ftr"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["gap"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["ga"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["gb"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["gm"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["grainger"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["gr"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["gt"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["gu"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["gw"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["hbo"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["homegoods"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["homesense"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["hotmail"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["hsbc"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["hyatt"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["ieee"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["info"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["intuit"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["ipiranga"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["itau"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["jmp"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["jm"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["jnj"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["jpmorgan"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["kh"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["km"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["kpmg"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["kpn"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["kp"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["kw"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["lanxess"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["lilly"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["lincoln"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["lk"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["lr"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["marshalls"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["mattel"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["mh"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["microsoft"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["mil"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["mint"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["mlb"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["mobi"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["mp"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["mt"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["mv"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["nba"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["ne"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["netflix"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["neustar"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["nfl"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["nike"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["ni"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["np"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["nr"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["office"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["pa"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["pfizer"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["ph"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["pn"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["praxi"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["prudential"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["pru"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["ps"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["py"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["sas"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["sj"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["skype"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["sohu"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["staples"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["statefarm"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["sv"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["sz"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["target"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["tjmaxx"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["tj"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["tjx"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["tkmaxx"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["tt"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["va"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["vivo"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["vn"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["weatherchannel"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["weather"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["williamhill"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["windows"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["winners"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["xbox"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["xn--54b7fta0cc"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["xn--czr694b"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["xn--fzc2c9e2c"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["xn--imr513n"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["xn--mgba3a3ejt"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["xn--mgbai9azgqp6j"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["xn--mgbayh7gpa"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["xn--mgbc0a9azcg"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["xn--mgbpl2fh"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["xn--node"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["xn--nyqy26a"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["xn--otu796d"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["xn--qxam"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["xn--rhqv96g"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["xn--wgbh1c"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["xn--xkc2al3hye2a"] = {"_privateRegistry": True}  # no whois server found in iana
ZZ["zw"] = {"_privateRegistry": True}  # no whois server found in iana

# ZZ["web"] = {"_privateRegistry": True} # no whois server found in iana

# IANA special-use domain names, https://www.iana.org/assignments/special-use-domain-names/
# The names and all their subdomains have no whois or rdap data: query() raises WhoisReservedDomainError
# (the value: the RFC) before any lookup. Not here: example.com / example.net / example.org (real whois data at IANA)
# and the reverse zones under in-addr.arpa, ip6.arpa and eth-addr.arpa (more than 2 labels).
# analizer/investigateTld.py compares this list with the IANA registry.
ZZ["alt"] = {"_reserved": "RFC 9476"}
ZZ["example"] = {"_reserved": "RFC 6761"}
ZZ["invalid"] = {"_reserved": "RFC 6761"}
ZZ["local"] = {"_reserved": "RFC 6762"}
ZZ["localhost"] = {"_reserved": "RFC 6761"}
ZZ["onion"] = {"_reserved": "RFC 7686"}
ZZ["test"] = {"_reserved": "RFC 6761"}
ZZ["6tisch.arpa"] = {"_reserved": "RFC 9031"}
ZZ["eap.arpa"] = {"_reserved": "RFC 9965"}
ZZ["eap-noob.arpa"] = {"_reserved": "RFC 9140, RFC 9965 (deprecated)"}
ZZ["home.arpa"] = {"_reserved": "RFC 8375"}
ZZ["ipv4only.arpa"] = {"_reserved": "RFC 8880"}
ZZ["resolver.arpa"] = {"_reserved": "RFC 9462"}
ZZ["service.arpa"] = {"_reserved": "RFC 9665"}
