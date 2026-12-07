"""Template context shared by every page."""

from app_veltrix.models import SiteConfig


def site(request) -> dict:
    """`site_title`: the site's name from its configuration (pages, title bar, login); `site_name`: the name alone,
    empty when it is the default (the sidebar then shows Veltrix once)."""
    config = SiteConfig.load()
    name = config.name.strip()
    return {"site_title": config.title, "site_name": "" if name.lower() in ("", "veltrix") else name}
