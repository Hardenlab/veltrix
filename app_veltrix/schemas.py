"""Structured data that isn't a model: the collector's inventory, Grype's results, a finding's context.

The inventory follows the published format (schema/, docs/inventory-format.md): strict, an unknown key is an
error. Grype's output is read leniently: unknown keys are ignored, so a newer Grype never breaks the parsing. The
context stored in `Finding.context` is a `FindingRecord`.

# MARK index: Helpers, Inventory, Grype, Findings
"""

from datetime import datetime
from typing import Any, Literal

from django.utils.translation import gettext as _
from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator, model_validator

from app_veltrix.enums import ExposureLevel, Severity

# MARK: Helpers


def _alias(name: str, other: str, default: Any = ..., **kwargs) -> Any:
    """A field read from `name` or from `other` (Grype's camelCase keys), serialized as `name`."""
    alias = AliasChoices(name, other)
    if "default_factory" in kwargs:
        return Field(validation_alias=alias, **kwargs)
    return Field(default, validation_alias=alias, **kwargs)


class Schema(BaseModel):
    """Base of what isn't the inventory: unknown keys are ignored, so a newer Grype never breaks the parsing."""

    model_config = ConfigDict(extra="ignore")


def split_digest(reference: str) -> tuple[str, str | None]:
    """`repo:tag@sha256:...` -> (`repo:tag`, `sha256:...`): the digest pins the content, the tag stays the name
    everything else reads (versions, decisions, findings). A reference pinned by digest only stays as it is.
    """
    name, at, digest = reference.partition("@")
    if at and ":" in name.rsplit("/", 1)[-1]:
        return name, digest
    return reference, None


# MARK: Inventory

#: Formats and versions of the collector's files this app reads (docs/inventory-format.md, schema/).
INVENTORY_FORMAT, SBOMS_FORMAT, FORMAT_VERSION = "veltrix-inventory", "veltrix-sboms", 1


class Strict(BaseModel):
    """Base of the collector's files: they follow a published JSON Schema, an unknown key is an error."""

    model_config = ConfigDict(extra="forbid")


class Mount(Strict):
    """A container mount."""

    type: str
    source: str | None = None
    target: str
    read_write: bool = False


class Port(Strict):
    """A published port."""

    container_port: int
    protocol: str = "tcp"
    host_ip: str | None = None
    host_port: str | None = None

    @property
    def label(self) -> str:
        """`8080->80/tcp`, with the address when the port is bound to one (`127.0.0.1:8080->80/tcp`)."""
        host = f"{self.host_ip}:{self.host_port}" if self.host_ip else (self.host_port or "")
        return f"{host}->{self.container_port}/{self.protocol}" if host else f"{self.container_port}/{self.protocol}"


class KeyExchange(Strict):
    """How a service agreed on its keys, measured by the collector from the host (collector key_exchange.py)."""

    service: Literal["tls", "ssh"]
    guest: str
    #: None for SSH: it belongs to the guest.
    container: str | None = None
    address: str
    port: int
    server_name: str | None = None
    #: post-quantum, classic, no-tls, needs-name, unreachable, error.
    result: str
    #: The group or methods agreed, or why there is none.
    detail: str
    measured_at: datetime

    @property
    def judged(self) -> bool:
        """Measured for real: post-quantum or classic (the rest says nothing about the keys)."""
        return self.result in (KEX_POST_QUANTUM, KEX_CLASSIC)


KEX_POST_QUANTUM, KEX_CLASSIC, KEX_NO_TLS, KEX_NEEDS_NAME, KEX_UNREACHABLE = (
    "post-quantum",
    "classic",
    "no-tls",
    "needs-name",
    "unreachable",
)


class Container(Strict):
    """A container of a guest, as the collector measured it."""

    name: str
    id: str
    image: str
    image_id: str | None = None
    image_missing: bool = False
    #: The registry digest the image was pulled with (`repo@sha256:...`); None for images built locally.
    repo_digest: str | None = None
    image_created: str | None = None
    state: str
    health: str | None = None
    healthcheck: bool = False
    user: str = ""
    labels: dict[str, str] = Field(default_factory=dict)
    privileged: bool = False
    memory_limit: int = 0
    memory_swap_limit: int = 0
    restart_policy: str | None = None
    network_mode: str | None = None
    devices: list[str] = Field(default_factory=list)
    cap_add: list[str] = Field(default_factory=list)
    ports: list[Port] = Field(default_factory=list)
    mounts: list[Mount] = Field(default_factory=list)

    #: The digest the compose file pins the image to (`image: repo:tag@sha256:...`), kept apart from `image`.
    #: Derived, not in the file.
    pinned_digest: str | None = Field(default=None, exclude=True)
    #: Its published TCP ports as measured (Inventory.key_exchange). Derived, not in the file.
    key_exchange: list[KeyExchange] = Field(default_factory=list, exclude=True)

    @model_validator(mode="after")
    def _split_pinned_digest(self):
        self.image, self.pinned_digest = split_digest(self.image)
        return self

    @property
    def image_hex(self) -> str:
        """The image ID without the `sha256:` prefix (the name of its SBOM)."""
        return (self.image_id or "").removeprefix("sha256:")


class Guest(Strict):
    """A machine of the host: a VM, a system container (LXC), or the host itself."""

    id: str
    name: str
    kind: str
    state: str
    autostart: bool | None = None
    addresses: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    runtime: str | None = None
    inspected: bool = False
    containers_at: datetime | None = None
    containers: list[Container] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)
    #: Its SSH server as measured (Inventory.key_exchange). Derived, not in the file.
    ssh: KeyExchange | None = Field(default=None, exclude=True)

    @property
    def running(self) -> bool:
        return self.state == "running"


class Collector(Strict):
    name: str
    version: str
    provider: str
    hostname: str | None = None


class InventoryFile(Strict):
    """inventory.json (schema/inventory-v1.json)."""

    format: Literal["veltrix-inventory"]
    version: Literal[1]
    collector: Collector
    collected_at: datetime
    errors: list[str] = Field(default_factory=list)
    guests: list[Guest] = Field(default_factory=list)
    key_exchange: list[KeyExchange] | None = None


class SbomEntry(Strict):
    """One SBOM made by the collector (sboms/index.json, keyed by image ID without `sha256:`)."""

    image: str
    guests: list[str] = Field(default_factory=list)
    packages: int = 0
    created_at: datetime
    syft_version: str | None = None
    #: None: Syft's SBOM alone (sbom-enrich not installed on the host, or it failed on this image).
    sbom_enrich_version: str | None = None
    #: Native files nothing identifies (coverage/<image id>.json); None without sbom-enrich.
    unidentified: int | None = None

    @field_validator("image")
    @classmethod
    def _without_digest(cls, value: str) -> str:
        return split_digest(value)[0]


class SbomIndex(Strict):
    """sboms/index.json (schema/sboms-v1.json)."""

    format: Literal["veltrix-sboms"]
    version: Literal[1]
    generated_at: datetime
    syft_version: str | None = None
    sbom_enrich_version: str | None = None
    created: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    images: dict[str, SbomEntry] = Field(default_factory=dict)


class UnidentifiedEntry(Strict):
    path: str
    #: The Python package that bundles it, when it is a bundled library.
    package: str | None = None


class CoverageDocument(Strict):
    """coverage/<image id>.json (schema/coverage-v1.json): the native files of an image nothing identifies."""

    format: Literal["veltrix-coverage"]
    version: Literal[1]
    image: str
    native_files: int = 0
    unidentified: list[UnidentifiedEntry] = Field(default_factory=list)


class Inventory(BaseModel):
    """Everything the collector wrote, as read by services.inventory.load_inventory."""

    collector: Collector | None = None
    #: None when inventory.json couldn't be read.
    collected_at: datetime | None = None
    #: What the collector couldn't read in its last round.
    collector_errors: list[str] = Field(default_factory=list)
    guests: list[Guest] = Field(default_factory=list)
    #: None when the collector doesn't measure it (an older collector, or turned off in its configuration).
    key_exchange: list[KeyExchange] | None = None
    sboms: SbomIndex | None = None
    #: Files the app couldn't read: reported as errors of the check.
    errors: list[str] = Field(default_factory=list)

    def guest(self, guest_id: str) -> Guest | None:
        return next((g for g in self.guests if g.id == guest_id), None)

    def containers(self) -> list[tuple[Guest, Container]]:
        """Every (guest, container), in inventory order."""
        return [(g, c) for g in self.guests for c in g.containers]

    @property
    def sbom_index(self) -> dict[str, SbomEntry]:
        return self.sboms.images if self.sboms else {}


# MARK: Grype


class GrypeFix(Schema):
    versions: list[str] = Field(default_factory=list)
    state: str = "unknown"


class GrypeKev(Schema):
    cve: str | None = None
    product: str | None = None
    date_added: str | None = _alias("date_added", "dateAdded", None)
    ransomware: str | None = _alias("ransomware", "knownRansomwareCampaignUse", None)


class GrypeEpss(Schema):
    epss: float = 0.0


class GrypeCwe(Schema):
    cwe: str | None = None


class GrypeVulnerability(Schema):
    id: str
    severity: Severity = Severity.UNKNOWN
    data_source: str | None = Field(None, validation_alias="dataSource")
    description: str | None = None
    fix: GrypeFix = Field(default_factory=GrypeFix)
    known_exploited: list[GrypeKev] = Field(default_factory=list, validation_alias="knownExploited")
    epss: list[GrypeEpss] = Field(default_factory=list)
    cwes: list[GrypeCwe] = Field(default_factory=list)
    risk: float | None = None

    @field_validator("severity", mode="before")
    @classmethod
    def _lower(cls, value):
        return (value or "unknown").lower()

    @field_validator("known_exploited", "epss", "cwes", mode="before")
    @classmethod
    def _none_is_empty(cls, value):
        return value or []


class GrypeLocation(Schema):
    path: str


class GrypeArtifact(Schema):
    name: str
    version: str
    type: str
    locations: list[GrypeLocation] = Field(default_factory=list)


class GrypeMatch(Schema):
    vulnerability: GrypeVulnerability
    artifact: GrypeArtifact


class GrypeDocument(Schema):
    """`grype -o json` output: only the matches are used."""

    matches: list[GrypeMatch] = Field(default_factory=list)


# MARK: Findings


class Usage(Schema):
    """Where and how an image runs: one entry per container using it."""

    guest: str
    guest_name: str
    container: str
    state: str
    exposure: str
    level: ExposureLevel
    #: True when the level comes from a declaration, False when it is the default for undeclared containers.
    declared: bool = True
    ports: list[Port] = Field(default_factory=list)
    user: str = "root"
    privileged: bool = False
    cap_add: list[str] = Field(default_factory=list)
    devices: list[str] = Field(default_factory=list)
    mounts: list[Mount] = Field(default_factory=list)

    @property
    def where(self) -> str:
        return f"{self.guest}/{self.container}"


class PackageHit(Schema):
    """A vulnerable package found in an image."""

    name: str
    version: str
    type: str
    paths: list[str] = Field(default_factory=list)
    fix_versions: list[str] = Field(default_factory=list)
    fix_state: str = "unknown"

    @property
    def fix_label(self) -> str:
        return ", ".join(self.fix_versions) or _("no fix")


class FindingRecord(Schema):
    """One reported vulnerability of one image (image without tag + CVE), with all its context.

    Stored in `Finding.context`: what the morning email, the web pages and the analysis agent read.
    """

    image: str
    tag: str = ""
    image_id: str = ""
    cve: str
    severity: Severity
    kev: list[GrypeKev] = Field(default_factory=list)
    epss: float = 0.0
    risk: float | None = None
    description: str = ""
    url: str | None = None
    cwe: list[str | None] = Field(default_factory=list)
    packages: list[PackageHit] = Field(default_factory=list)
    usage: list[Usage] = Field(default_factory=list)

    @field_validator("severity", mode="before")
    @classmethod
    def _lower(cls, value):
        return (value or "unknown").lower()

    @property
    def key(self) -> tuple[str, str]:
        return self.image, self.cve

    @property
    def is_kev(self) -> bool:
        return bool(self.kev)

    @property
    def link(self) -> str:
        """The advisory page (only http/https links from Grype; NVD otherwise)."""
        if self.url and self.url.startswith(("https://", "http://")):
            return self.url
        return f"https://nvd.nist.gov/vuln/detail/{self.cve}"

    @property
    def level(self) -> ExposureLevel:
        """The most exposed use of the image (UNUSED when no container runs it any more)."""
        return min((u.level for u in self.usage), default=ExposureLevel.UNUSED)

    @property
    def containers(self) -> str:
        return ", ".join(sorted({u.where for u in self.usage}))

    @property
    def most_exposed(self) -> Usage | None:
        return min(self.usage, key=lambda u: u.level, default=None)
