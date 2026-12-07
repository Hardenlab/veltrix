"""The kinds of notification target the pages offer, each with its own fields: the app builds the Apprise URL, the
user never writes one (except with "Other", for those who know Apprise).

A kind decides the format: email gets the whole report (HTML), chats a short text with the link to the app.

# MARK index: Fields, Builders, Kinds
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import quote, urlsplit

from django.utils.translation import gettext_lazy as _

HTML, TEXT = "html", "text"

# MARK: Fields


@dataclass(frozen=True)
class Field:
    name: str
    label: str
    help: str = ""
    #: Never shown again once saved: left empty on a change, the saved value stays.
    secret: bool = False
    required: bool = True
    #: text, email, number, url or choice
    type: str = "text"
    choices: tuple = ()
    default: str | int = ""
    placeholder: str = ""


@dataclass(frozen=True)
class Kind:
    key: str
    label: str
    description: str
    fields: tuple[Field, ...]
    build: Callable[[dict], str]
    summary: Callable[[dict], str]
    #: html or text; None: the user chooses (field `format`).
    format: str | None = TEXT
    help_url: str = ""
    help_label: str = ""
    group: str = field(default="chat")


# MARK: Builders


def q(value) -> str:
    return quote(str(value), safe="")


def smtp_url(*, user: str, password: str, host: str, port: int, mode: str, sender: str, to: str) -> str:
    return f"mailtos://{q(user)}:{q(password)}@{host}:{int(port)}/{q(to)}?smtp={host}&mode={mode}&from={q(sender)}"


def _gmail(v: dict) -> str:
    to = v.get("to") or v["address"]
    return smtp_url(
        user=v["address"],
        password=v["app_password"].replace(" ", ""),
        host="smtp.gmail.com",
        port=587,
        mode="starttls",
        sender=v["address"],
        to=to,
    )


def _outlook(v: dict) -> str:
    to = v.get("to") or v["address"]
    return smtp_url(
        user=v["address"],
        password=v["password"],
        host="smtp.office365.com",
        port=587,
        mode="starttls",
        sender=v["address"],
        to=to,
    )


def _smtp(v: dict) -> str:
    return smtp_url(
        user=v["username"],
        password=v["password"],
        host=v["host"],
        port=v["port"],
        mode=v["security"],
        sender=v["sender"],
        to=v["to"],
    )


def _ntfy(v: dict) -> str:
    server = urlsplit(v.get("server") or "https://ntfy.sh")
    scheme = "ntfy" if server.scheme == "http" else "ntfys"
    url = f"{scheme}://{server.netloc}/{q(v['topic'])}"
    return f"{url}?token={q(v['token'])}" if v.get("token") else url


def _host(value: str) -> str:
    """A server written as an address or a bare name: its host[:port]."""
    value = value.strip()
    return urlsplit(value if "://" in value else f"https://{value}").netloc


def _to(v: dict, key: str = "to", fallback: str = "address") -> str:
    return v.get(key) or v.get(fallback, "")


# MARK: Kinds

TO = Field(
    "to",
    _("Send to"),
    _("Empty: the same address. For more recipients, add one destination each."),
    required=False,
    type="email",
)

KINDS: dict[str, Kind] = {
    k.key: k
    for k in (
        Kind(
            "gmail",
            "Gmail",
            _("Email from a Gmail account, with the whole report."),
            (
                Field("address", _("Gmail address"), type="email", placeholder="name@gmail.com"),
                Field(
                    "app_password",
                    _("App password"),
                    _(
                        "Not your Google password: a 16-letter password for this app alone. It needs 2-Step "
                        "Verification on the account."
                    ),
                    secret=True,
                ),
                TO,
            ),
            _gmail,
            lambda v: f"{v['address']} → {_to(v)}",
            format=HTML,
            help_url="https://myaccount.google.com/apppasswords",
            help_label=_("Create an app password"),
            group="email",
        ),
        Kind(
            "outlook",
            "Outlook / Microsoft 365",
            _("Email from a Microsoft account, with the whole report."),
            (
                Field("address", _("Microsoft address"), type="email", placeholder="name@outlook.com"),
                Field(
                    "password",
                    _("App password"),
                    _("Some Microsoft accounts no longer allow sending this way: if the test fails, use another kind."),
                    secret=True,
                ),
                TO,
            ),
            _outlook,
            lambda v: f"{v['address']} → {_to(v)}",
            format=HTML,
            help_url="https://support.microsoft.com/account-billing/how-to-get-and-use-app-passwords-5896ed9b-4263-e681-128a-a6f2979a7944",
            help_label=_("How to get an app password"),
            group="email",
        ),
        Kind(
            "email",
            _("Email (other server)"),
            _("Email through any SMTP server (your provider, Resend, Brevo, your own), with the whole report."),
            (
                Field("host", _("SMTP server"), placeholder="smtp.example.org"),
                Field(
                    "security",
                    _("Security"),
                    type="choice",
                    choices=(("starttls", _("STARTTLS (usually port 587)")), ("ssl", _("SSL/TLS (usually port 465)"))),
                    default="starttls",
                ),
                Field("port", _("Port"), type="number", default=587),
                Field("username", _("Username"), _("Often the whole email address.")),
                Field("password", _("Password"), secret=True),
                Field("sender", _("From"), type="email", placeholder="veltrix@example.org"),
                Field("to", _("Send to"), _("For more recipients, add one destination each."), type="email"),
            ),
            _smtp,
            lambda v: f"{v['sender']} → {v['to']} ({v['host']})",
            format=HTML,
            group="email",
        ),
        Kind(
            "telegram",
            "Telegram",
            _("A message from your bot in a Telegram chat: a summary with the link to the app."),
            (
                Field("token", _("Bot token"), _("From @BotFather, after /newbot."), secret=True),
                Field(
                    "chat_id",
                    _("Chat id"),
                    _("A number: send any message to @userinfobot to read yours. Then write once to your bot."),
                    placeholder="123456789",
                ),
            ),
            lambda v: f"tgram://{v['token'].strip()}/{q(v['chat_id'].strip())}",
            lambda v: _("chat %(id)s") % {"id": v["chat_id"]},
            help_url="https://core.telegram.org/bots/features#botfather",
            help_label=_("How to create a bot"),
        ),
        Kind(
            "ntfy",
            "ntfy",
            _("A push notification on your phone through ntfy: a summary with the link to the app."),
            (
                Field("server", _("Server"), _("Empty: the public ntfy.sh."), required=False, type="url"),
                Field(
                    "topic",
                    _("Topic"),
                    _("On ntfy.sh anyone who knows the topic can read it: choose a long, hard to guess name."),
                ),
                Field("token", _("Access token"), _("Only if the topic is protected."), secret=True, required=False),
            ),
            _ntfy,
            lambda v: f"{_host(v.get('server') or 'ntfy.sh')}/{v['topic']}",
            help_url="https://docs.ntfy.sh/subscribe/phone/",
            help_label=_("Subscribe from the phone"),
        ),
        Kind(
            "discord",
            "Discord",
            _("A message in a Discord channel: a summary with the link to the app."),
            (
                Field(
                    "webhook",
                    _("Webhook address"),
                    _("Channel settings → Integrations → Webhooks → Copy webhook URL."),
                    secret=True,
                    type="url",
                    placeholder="https://discord.com/api/webhooks/…",
                ),
            ),
            lambda v: v["webhook"].strip(),
            lambda v: _("webhook"),
            help_url="https://support.discord.com/hc/articles/228383668",
            help_label=_("About webhooks"),
        ),
        Kind(
            "slack",
            "Slack",
            _("A message in a Slack channel: a summary with the link to the app."),
            (
                Field(
                    "webhook",
                    _("Webhook address"),
                    _("From an app with Incoming Webhooks turned on."),
                    secret=True,
                    type="url",
                    placeholder="https://hooks.slack.com/services/…",
                ),
            ),
            lambda v: v["webhook"].strip(),
            lambda v: _("webhook"),
            help_url="https://api.slack.com/messaging/webhooks",
            help_label=_("About incoming webhooks"),
        ),
        Kind(
            "matrix",
            "Matrix",
            _("A message in a Matrix room: a summary with the link to the app."),
            (
                Field("server", _("Server"), placeholder="matrix.org"),
                Field("username", _("Username"), _("Of an account for Veltrix alone.")),
                Field("password", _("Password"), secret=True),
                Field("room", _("Room"), placeholder="#room:matrix.org"),
            ),
            lambda v: f"matrixs://{q(v['username'])}:{q(v['password'])}@{_host(v['server'])}/{q(v['room'])}",
            lambda v: f"{v['room']} ({_host(v['server'])})",
        ),
        Kind(
            "apprise",
            _("Other (Apprise address)"),
            _("Any of the 100+ services Apprise knows, written as its address: for those who know Apprise."),
            (
                Field(
                    "url",
                    _("Apprise address"),
                    _("E.g. gotify://host/token or pover://user@token."),
                    secret=True,
                    placeholder="service://…",
                ),
                Field(
                    "format",
                    _("Content"),
                    type="choice",
                    choices=((TEXT, _("A summary with the link to the app")), (HTML, _("The whole report (HTML)"))),
                    default=TEXT,
                ),
            ),
            lambda v: v["url"].strip(),
            lambda v: "",  # the privacy form of the URL is shown instead (services.notifications)
            format=None,
            help_url="https://github.com/caronc/apprise/wiki",
            help_label=_("The services and their addresses"),
            group="other",
        ),
    )
}


def target_format(kind: str, values: dict) -> str:
    spec = KINDS[kind]
    return spec.format or (values.get("format") if values.get("format") in (HTML, TEXT) else TEXT)
