"""Ten minutes without asking again (John, 2026-12-19): once someone has confirmed an action with
their password, and a code if two-factor is on, the next consequential actions in the same browser
session don't ask again until ten minutes after that confirmation. Adding a server and confirming
its key, on one page, then take one password and code. The window belongs to the session: signing
out ends it, and it isn't extended by using it. One opened with a password alone doesn't count once
a code is needed: two-factor turned on since then."""

from __future__ import annotations

import math
from contextvars import ContextVar
from datetime import timedelta

from django.utils import timezone

WINDOW = timedelta(minutes=10)
_KEY = "checker_confirmed_until"  # a POSIX time in the session, which only the server writes
_WITH_CODE = "checker_confirmed_with_code"

_request: ContextVar = ContextVar("checker_request", default=None)


def mark(request, with_code: bool) -> None:
    """Confirmed just now, with a code or without one: the window starts."""
    request.session[_KEY] = (timezone.now() + WINDOW).timestamp()
    request.session[_WITH_CODE] = with_code


def minutes_left(request) -> int:
    """Whole minutes, rounded up, before this session has to confirm again; 0 once it has to."""
    session = getattr(request, "session", None)
    user = getattr(request, "user", None)
    if session is None or user is None or not user.is_authenticated:
        return 0
    until = session.get(_KEY)
    if not isinstance(until, (int, float)) or isinstance(until, bool):
        return 0
    left = until - timezone.now().timestamp()
    if left <= 0 or left > WINDOW.total_seconds():  # one from the future isn't one this wrote
        return 0
    from checker.web import two_factor  # it reads the accounts, which read this

    if session.get(_WITH_CODE) is not True and two_factor.code_needed(request):
        return 0
    return math.ceil(left / 60)


def remember_request(get_response):
    """Middleware: the request, for the pages' password boxes, which are drawn by a macro that
    can't see the page's own variables."""

    def middleware(request):
        token = _request.set(request)
        try:
            return get_response(request)
        finally:
            _request.reset(token)

    return middleware


def minutes_left_now() -> int:
    """For the templates: `minutes_left` for the request being answered."""
    request = _request.get()
    return minutes_left(request) if request is not None else 0
