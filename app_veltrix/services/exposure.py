"""How exposed every container is, and where each image runs: the context that ranks the findings.

Exposure is declared (ExposureDeclaration), never guessed: for a whole guest, or for one of its containers (which
wins). A container no declaration covers counts as exposed to the internet, and the report says so. A container
declared on the local network only, on a guest that also runs an internet-exposed container, is "indirect":
reachable by whoever gets into its neighbour.
"""

from dataclasses import dataclass

from django.utils import timezone
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy

from app_veltrix.enums import ExposureLevel
from app_veltrix.models import ComplianceException, ExposureDeclaration, SiteConfig
from app_veltrix.schemas import Container, Guest, Inventory, Usage
from app_veltrix.services.labels import Labels

UNDECLARED = gettext_lazy(
    "not declared: treated as exposed to the internet (declaring it makes the analysis more precise)"
)

COMPOSE_PROJECT = "com.docker.compose.project"
COMPOSE_SERVICE = "com.docker.compose.service"

Declarations = dict[tuple[str, str], ExposureDeclaration]


@dataclass
class Exposure:
    level: ExposureLevel
    text: str
    declaration: ExposureDeclaration | None = None

    @property
    def declared(self) -> bool:
        return self.declaration is not None

    @property
    def own(self) -> bool:
        """Declared for this container (not inherited from its guest)."""
        return bool(self.declaration and self.declaration.container)


def container_key(container: Container) -> str:
    """How a declaration names a container: its Compose project and service ("app/caddy"), which survive a
    re-creation, or its name for a container not started by Compose."""
    project, service = container.labels.get(COMPOSE_PROJECT), container.labels.get(COMPOSE_SERVICE)
    return f"{project}/{service}" if project and service else container.name


def active_declarations() -> Declarations:
    """(guest, container key or "" for the whole guest) -> the declaration in force."""
    return {(d.guest, d.container): d for d in ExposureDeclaration.objects.active()}


def declaration_for(guest: Guest, container: Container, declarations: Declarations) -> ExposureDeclaration | None:
    """The container's own declaration (by Compose key, or by name), else its guest's."""
    for key in (container_key(container), container.name, ""):
        if (d := declarations.get((guest.id, key))) is not None:
            return d
    return None


def declared_exposure(guest: Guest, container: Container, declarations: Declarations) -> Exposure:
    """The container's own exposure, before looking at its neighbours."""
    d = declaration_for(guest, container, declarations)
    if d is None:
        return Exposure(ExposureLevel.INTERNET, str(UNDECLARED))
    if d.level == ExposureLevel.INTERNET:
        text = _("exposed to the internet (declared: %(reason)s)") % {"reason": d.reason} if d.reason else None
        return Exposure(ExposureLevel.INTERNET, text or _("exposed to the internet (declared)"), d)
    text = _("local network only (declared: %(reason)s)") % {"reason": d.reason} if d.reason else None
    return Exposure(ExposureLevel.LAN, text or _("local network only (declared)"), d)


def exposures(
    inventory: Inventory,
    *,
    declarations: Declarations | None = None,
    config: SiteConfig | None = None,
) -> dict[tuple[str, str], Exposure]:
    """(guest id, container name) -> exposure, for every container of the inventory not ignored."""
    declarations = active_declarations() if declarations is None else declarations
    config = config or SiteConfig.load()
    ignored = Ignored(config)
    result: dict[tuple[str, str], Exposure] = {}
    for guest in inventory.guests:
        containers = [c for c in guest.containers if not ignored(guest.id, c)]
        own = {c.name: declared_exposure(guest, c, declarations) for c in containers}
        exposed = sorted(name for name, e in own.items() if e.level == ExposureLevel.INTERNET)
        for c in containers:
            e = own[c.name]
            if e.level == ExposureLevel.LAN and exposed:
                e = Exposure(
                    ExposureLevel.INDIRECT,
                    _(
                        "declared local network only, but on the same guest as %(names)s, exposed to the internet: "
                        "whoever breaks into it can reach this one too"
                    )
                    % {"names": ", ".join(exposed)},
                    e.declaration,
                )
            result[(guest.id, c.name)] = e
    return result


class Ignored:
    """Which containers are left out of everything (not monitored, not checked, no versions): throw-away ones, by a
    label or by an exception "ignored altogether" (ComplianceException.ignore)."""

    def __init__(self, config: SiteConfig | None = None):
        self.config = config or SiteConfig.load()
        today = timezone.localdate()
        self.exceptions = [e for e in ComplianceException.objects.active().filter(ignore=True) if e.in_force(today)]

    def __call__(self, guest_id: str, container: Container) -> bool:
        if Labels.of(container.labels, self.config).ignored:
            return True
        names = (container_key(container), container.name)
        return any(e.covers(guest_id, names) for e in self.exceptions)


def usage_by_image(
    inventory: Inventory,
    *,
    declarations: Declarations | None = None,
    config: SiteConfig | None = None,
) -> dict[str, list[Usage]]:
    """Image ID (without `sha256:`) -> every container running it, with its exposure."""
    levels = exposures(inventory, declarations=declarations, config=config)
    usage: dict[str, list[Usage]] = {}
    for guest, c in inventory.containers():
        if (e := levels.get((guest.id, c.name))) is None:
            continue
        usage.setdefault(c.image_hex, []).append(
            Usage(
                guest=guest.id,
                guest_name=guest.name,
                container=c.name,
                state=c.state,
                exposure=e.text,
                level=e.level,
                declared=e.declared,
                ports=c.ports,
                user=c.user or "root",
                privileged=c.privileged,
                cap_add=c.cap_add,
                devices=c.devices,
                mounts=c.mounts,
            )
        )
    return usage
