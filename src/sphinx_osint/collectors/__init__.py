"""Collector registry, in execution order."""

from .dns_ import DnsRecords, Resolve, ZoneTransfer
from .dorks import GoogleDorks
from .infra import DomainRDAP, IPAttribution
from .people import DeHashed, GitHubCode, Hunter
from .people_extra import CompaniesHouse, DocumentMetadata, GitHubOrg, InferEmails, LinkedInSearch
from .shodan_ import ShodanDNS, ShodanHosts, ShodanSearch
from .subdomains import AlienVaultOTX, CertSpotter, CrtSh, HackerTarget, SecurityTrails, VirusTotal, Wayback
from .web import HttpProbe

# Order matters: enumeration (incl. dorks, which can reveal hosts) ->
# resolution -> attribution -> services -> re-attribute new IPs -> people -> active.
PIPELINE = [
    DomainRDAP,
    DnsRecords,
    CrtSh,
    CertSpotter,
    HackerTarget,
    AlienVaultOTX,
    VirusTotal,
    SecurityTrails,
    ShodanDNS,
    Wayback,
    GoogleDorks,
    ZoneTransfer,
    Resolve,
    IPAttribution,
    ShodanHosts,
    ShodanSearch,
    IPAttribution,  # attribute IPs that Shodan search added
    Hunter,
    DeHashed,
    LinkedInSearch,
    CompaniesHouse,
    GitHubOrg,
    GitHubCode,
    DocumentMetadata,
    InferEmails,  # last people step: needs names + observed emails
    HttpProbe,
]

ALL = {c.name: c for c in PIPELINE}
