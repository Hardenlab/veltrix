"""Reading tags and digests from container registries (Docker Hub, ghcr.io, any registry speaking the v2 API).

Only two calls, both without downloading an image: the tag list and a HEAD on a tag's manifest (on Docker Hub a
HEAD doesn't count towards the anonymous pull limit). Access is anonymous: on a 401 the registry says where to get
a pull token (`WWW-Authenticate: Bearer realm=...`), which is fetched once per repository and reused.

# MARK index: References, Client, HTTP
"""

import json
import logging
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from email.message import Message

from django.utils.translation import gettext as _

logger = logging.getLogger(__name__)

TIMEOUT = 20
#: Tag list pages followed at most (1000 tags each).
MAX_PAGES = 30
#: The manifest kinds a HEAD accepts: the multi-platform index first, so the digest matches what `docker pull` records.
MANIFEST_TYPES = ", ".join(
    (
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    )
)
USER_AGENT = "veltrix"

# MARK: References


@dataclass(frozen=True)
class ImageRef:
    """`[registry/]repository[:tag]` split the way Docker reads it."""

    registry: str
    repository: str
    tag: str

    @property
    def host(self) -> str:
        """Where the registry API answers (Docker Hub's API isn't on docker.io)."""
        return "registry-1.docker.io" if self.registry == "docker.io" else self.registry


def parse_reference(reference: str) -> ImageRef | None:
    """The parts of an image reference; None for references pinned by digest (nothing newer to look for)."""
    if "@" in reference:
        return None
    name, tag = reference, "latest"
    last = reference.rsplit("/", 1)[-1]
    if ":" in last:
        name, _, tag = reference.rpartition(":")
    first, _, rest = name.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        registry, repository = first, rest
    else:
        registry, repository = "docker.io", name
    if registry == "docker.io" and "/" not in repository:
        repository = f"library/{repository}"
    return ImageRef(registry, repository, tag)


def digest_of(pulled: str | None) -> str | None:
    """`sha256:...` from Docker's RepoDigest (`repo@sha256:...`)."""
    return pulled.rpartition("@")[2] if pulled and "@" in pulled else None


# MARK: Client


class RegistryError(RuntimeError):
    """The registry couldn't be read (network, refused token, rate limit): the image is skipped this round."""


_BEARER_PARAM = re.compile(r'(\w+)="([^"]*)"')
_NEXT_LINK = re.compile(r'<([^>]+)>\s*;\s*rel="?next"?')


@dataclass
class RegistryClient:
    """Anonymous v2 API client; keeps one pull token per repository for the life of the client."""

    timeout: int = TIMEOUT
    _tokens: dict[tuple[str, str], str] = field(default_factory=dict)

    def tags(self, ref: ImageRef) -> list[str]:
        """Every tag of the repository."""
        url = f"https://{ref.host}/v2/{ref.repository}/tags/list?n=1000"
        tags: list[str] = []
        for _page in range(MAX_PAGES):
            body, headers = self._get(ref, url)
            tags += json.loads(body).get("tags") or []
            link = _NEXT_LINK.search(headers.get("Link", ""))
            if not link:
                return tags
            url = urllib.parse.urljoin(url, link.group(1))
        logger.warning("tag list of %s cut at %d pages", ref.repository, MAX_PAGES)
        return tags

    def digest(self, ref: ImageRef) -> str:
        """The registry digest the tag points to now."""
        url = f"https://{ref.host}/v2/{ref.repository}/manifests/{ref.tag}"
        _body, headers = self._get(ref, url, method="HEAD", accept=MANIFEST_TYPES)
        digest = headers.get("Docker-Content-Digest")
        if not digest:
            raise RegistryError(
                _("%(image)s: the registry gave no digest") % {"image": f"{ref.registry}/{ref.repository}:{ref.tag}"}
            )
        return digest

    # MARK: HTTP

    def _get(self, ref: ImageRef, url: str, *, method: str = "GET", accept: str = "application/json"):
        headers = {"Accept": accept, "User-Agent": USER_AGENT}
        key = (ref.host, ref.repository)
        for attempt in range(2):
            if token := self._tokens.get(key):
                headers["Authorization"] = f"Bearer {token}"
            try:
                return self._open(url, method=method, headers=headers)
            except urllib.error.HTTPError as exc:
                challenge = exc.headers.get("WWW-Authenticate", "")
                if exc.code == 401 and attempt == 0 and challenge.lower().startswith("bearer"):
                    self._tokens[key] = self._token(challenge)
                    continue
                if exc.code == 429:
                    raise RegistryError(
                        _("%(registry)s: too many requests (registry limit)") % {"registry": ref.registry}
                    ) from exc
                raise RegistryError(f"{ref.registry}/{ref.repository}: HTTP {exc.code}") from exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                raise RegistryError(
                    _("%(registry)s: not reachable (%(error)s)") % {"registry": ref.registry, "error": exc}
                ) from exc
        raise RegistryError(_("%(repository)s: access denied") % {"repository": f"{ref.registry}/{ref.repository}"})

    def _token(self, challenge: str) -> str:
        """An anonymous pull token from the realm named by the registry."""
        params = dict(_BEARER_PARAM.findall(challenge))
        realm = params.pop("realm", "")
        if not realm.startswith("https://"):
            raise RegistryError(_("invalid token address: %(realm)r") % {"realm": realm})
        try:
            body, _headers = self._open(
                f"{realm}?{urllib.parse.urlencode(params)}", method="GET", headers={"User-Agent": USER_AGENT}
            )
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise RegistryError(_("no token from %(realm)s (%(error)s)") % {"realm": realm, "error": exc}) from exc
        data = json.loads(body)
        token = data.get("token") or data.get("access_token")
        if not token:
            raise RegistryError(_("%(realm)s: answer without a token") % {"realm": realm})
        return token

    def _open(self, url: str, *, method: str, headers: dict[str, str]) -> tuple[bytes, Message]:
        """(body, headers); the headers are case-insensitive (ghcr.io sends them in lower case)."""
        if not url.startswith("https://"):
            raise RegistryError(_("not an https address: %(url)r") % {"url": url})
        request = urllib.request.Request(url, method=method, headers=headers)  # noqa: S310 # https only, checked above
        with urllib.request.urlopen(request, timeout=self.timeout) as response:  # nosec B310 # noqa: S310 # https only
            return response.read(), response.headers
