"""Pages use Jinja2, with the report's rule: every printed value is escaped and has its
invisible characters shown, whether or not the template asked. Host text can't opt out."""

from django.db import DatabaseError
from django.urls import NoReverseMatch, reverse
from jinja2 import Environment, Undefined
from markupsafe import Markup, escape

from checker.product import product_name
from checker.report import _finalize, visible
from checker.scoring import band_phrase, percent
from checker.web.wording import when


def host_url(name: str) -> str | None:
    """A host's page, or None for a name no URL can hold: it mustn't take down the list."""
    try:
        return reverse("host", kwargs={"name": name})
    except NoReverseMatch:
        return None


def _finalize_page(value):
    """The report's rule, plus Django's own safe markup (the CSRF field). Text from a
    host is a plain string, which has no __html__, so it can't pass as markup."""
    if isinstance(value, Undefined):
        return ""
    return value if hasattr(value, "__html__") else _finalize(value)


def breakable(value) -> Markup:
    """Text from a server, made visible and escaped as any is, with a chance to break the line
    after each slash, so wrapped paths and addresses break there before anywhere (U.6). The
    break is markup (`<wbr>`): the text itself, as copied, is untouched."""
    return escape(str(visible(value))).replace("/", Markup("/<wbr>"))


def wrapping(url: str, wrap: bool) -> str:
    """A link on a server's page that keeps its choice about long lines (U.6): `wrap=0`
    joined to the address's own query, before any fragment, once someone has chosen one line."""
    if wrap:
        return url
    base, hashed, fragment = url.partition("#")
    return f"{base}{'&' if '?' in base else '?'}wrap=0{hashed}{fragment}"


def fully_signed_in(request) -> bool:
    """As the gate sees it, for pages it doesn't reach, like a missing address. An error page
    mustn't fail for want of it."""
    from django.conf import settings
    from django_otp import user_has_device

    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated:
        return False
    try:
        is_verified = getattr(user, "is_verified", None)
        if is_verified is not None and is_verified():
            return True
        return not user_has_device(user) and not settings.CHECKER_TWO_FACTOR_REQUIRED
    except DatabaseError:
        return False


def full_access(request) -> bool:
    """For hiding what the gate would refuse. An error page mustn't fail for want of it."""
    from checker.web.accounts import has_full_access  # needs Django set up

    user = getattr(request, "user", None)
    if user is None:
        return False
    try:
        return has_full_access(user)
    except DatabaseError:
        return False


def done_notice(request):
    """What the page should say an action just did, if one sent someone back to it."""
    from checker.web import notices  # it needs Django set up further than this module does

    return notices.done_notice(request)


def two_factor_nudge(request) -> str | None:
    """What the reminder on every page should say, if anything: "off" or "unsaved"."""
    from checker.web import two_factor  # it needs Django set up further than this module does

    if not fully_signed_in(request):
        return None
    try:
        if not two_factor.is_on(request.user):
            return "off"
        return "unsaved" if two_factor.codes_unsaved(request.user) else None
    except DatabaseError:
        return None


def machine_notices(request) -> list[str]:
    """What the page should say about this machine, from what its root service wrote down: for
    people with full access, who look after it, and only once they're fully signed in."""
    from checker import machine_status

    if not fully_signed_in(request) or not full_access(request):
        return []
    return machine_status.notices()


DECIDE_FORMS = ("baseline_accept", "rule_approve", "rule_refuse", "rule_discard", "rules_ask")


def alert_strip(request):
    """The servers that need attention now, for the strip under the top bar: not on the Servers
    page, which says it already, nor on the one server's own pages. If the results can't be read,
    a strip that says so: the Servers page says why."""
    from checker.inventory import home
    from checker.web import alerts

    if not fully_signed_in(request):
        return None
    match = getattr(request, "resolver_match", None)
    page = getattr(match, "url_name", "") or ""
    if page == "fleet":
        return None
    try:
        found = alerts.urgent(home())
    except Exception:  # noqa: BLE001 - the strip mustn't take the page down
        return alerts.UNREADABLE
    if found and len(found.names) == 1:
        # Not on that server's own pages: its page (its evidence is there) or deciding about it.
        deciding = page == "decide" or page in DECIDE_FORMS  # a form there shown again
        here = (getattr(match, "kwargs", None) or {}).get("name") or (
            (request.GET.get("host") or request.POST.get("host")) if deciding else None
        )
        server_pages = ("host", "host_findings", "host_in_order")
        if (page in server_pages or deciding) and here == found.names[0]:
            return None
    return found


def update_notice(request):
    """A newer version, for people with full access, from what the last daily check wrote down.
    Opening a page is also when a check that's due gets started, in the background."""
    from checker import updates
    from checker.inventory import home

    if not fully_signed_in(request) or not full_access(request):
        return None
    try:
        base = home()
        if updates.due(base):
            updates.check_in_background(base)
        return updates.notice(base)
    except Exception:  # noqa: BLE001 - a notice mustn't take the page down
        return None


def theme(request) -> str:
    """ "light" or "dark" when chosen in the top bar; empty to follow the browser."""
    from django.conf import settings

    chosen = getattr(request, "COOKIES", {}).get(settings.CHECKER_THEME_COOKIE, "")
    return chosen if chosen in ("light", "dark") else ""


def page_back(request) -> str:
    """Where choosing a theme returns to: this page, unless it came from a form."""
    if getattr(request, "method", "") == "GET":
        return request.get_full_path()
    return reverse("fleet")


def initial(request) -> str:
    """The first letter of the signed-in name, for the round badge in the top bar."""
    user = getattr(request, "user", None)
    name = user.get_username() if user is not None and user.is_authenticated else ""
    return name[:1].upper()


SECTIONS = (  # which part of the top bar each page belongs to, by its URL name's start
    ("two_factor", "security"),
    ("password_change", "security"),
    ("check", "checks"),
    ("analyze", "checks"),
    ("threats", "threats"),
    ("activity", "activity"),
    ("help", "help"),
    ("fleet", "servers"),
    ("host", "servers"),
    ("decide", "servers"),
    ("baseline", "servers"),
    ("rule", "servers"),
)


def section(request) -> str:
    """The top bar's entry for this page: everything not named above is under Manage."""
    match = getattr(request, "resolver_match", None)
    name = getattr(match, "url_name", "") or ""
    for start, part in SECTIONS:
        if name.startswith(start):
            return part
    return "manage" if name else ""


def environment(**options) -> Environment:
    options.update(autoescape=True, finalize=_finalize_page, trim_blocks=True, lstrip_blocks=True)
    env = Environment(**options)  # noqa: S701 - autoescape is set just above
    env.filters["visible"] = visible
    env.filters["percent"] = percent
    env.filters["band_phrase"] = band_phrase
    env.filters["when"] = when
    env.filters["breakable"] = breakable
    env.filters["wrapping"] = wrapping
    env.globals["url"] = lambda view, **kwargs: reverse(view, kwargs=kwargs or None)
    env.globals["product_name"] = product_name
    env.globals["done_notice"] = done_notice
    env.globals["two_factor_nudge"] = two_factor_nudge
    env.globals["machine_notices"] = machine_notices
    env.globals["update_notice"] = update_notice
    env.globals["theme"] = theme
    env.globals["page_back"] = page_back
    env.globals["initial"] = initial
    env.globals["section"] = section
    env.globals["fully_signed_in"] = fully_signed_in
    env.globals["full_access"] = full_access
    env.globals["host_url"] = host_url
    env.globals["alert_strip"] = alert_strip
    return env
