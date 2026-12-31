"""Pages. Viewing pages read the results; the only writes here are to accounts, sessions and the
record of who looked."""

from __future__ import annotations

import getpass
import hashlib
import json
import re
import sys
from datetime import UTC, timedelta
from urllib.parse import urlencode, urlsplit

import yaml
from django.conf import settings
from django.contrib.auth import (
    authenticate,
    get_user_model,
    login,
    logout,
    update_session_auth_hash,
)
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import AnonymousUser
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.db import DatabaseError, transaction
from django.http import HttpResponse, HttpResponseRedirect
from django.shortcuts import render
from django.urls import Resolver404, resolve, reverse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_GET, require_http_methods, require_POST
from django_otp import login as otp_login
from markupsafe import escape
from pydantic import ValidationError as InvalidSettings

from checker import __version__, credentials, machine_status, schedule, updates
from checker.database import DATABASE_ERRORS
from checker.evidence import EvidenceError, load_config
from checker.fleet import read_evidence, read_fleet, read_host, read_threats
from checker.inventory import home, load_inventory
from checker.report import visible
from checker.settings import HostChangedMeanwhile, remove_host
from checker.settings import change_host as settings_change_host
from checker.web import (
    accounts,
    alerts,
    confirmed,
    decide,
    first_setup,
    manage,
    purging,
    runs,
    setting_forms,
    templating,
    threat_updates,
    two_factor,
    where_from,
    wording,
)
from checker.web.actions import ActionFailed, action, record, record_if_possible
from checker.web.app import HERE
from checker.web.manage import _shown
from checker.web.middleware import before_second_step, for_viewers, setting_it_up
from checker.web.models import UPDATE_CHOICES, UPDATE_EVERY, ActionRecord, CheckRun, Preferences
from checker.web.notices import say_done
from checker.web.problems import Problem, as_problems, beside_fields, in_form, on_form
from checker.whitelist import WhitelistError

# Where a login may go on to: not a form's address, which would land on an error.
VIEWABLE = {
    "fleet",
    "host",
    "host_findings",
    "host_in_order",
    "evidence",
    "threats",
    "activity",
    "checks",
    "check",
    "decide",
    "manage",
    "manage_add",
    "manage_server",
    "manage_threats",
    "threat_rule",
    "manage_settings",
    "manage_schedule",
    "manage_purge",
    "first_setup",
    "manage_prepare",
    "manage_people",
    "manage_person",
    "two_factor_manage",
}


def _safe_next(request) -> str:
    wanted = request.POST.get("next") or request.GET.get("next") or ""
    if url_has_allowed_host_and_scheme(
        wanted, allowed_hosts={request.get_host()}, require_https=request.is_secure()
    ):
        try:
            if resolve(urlsplit(wanted).path).url_name in VIEWABLE:
                return wanted
        except Resolver404:
            pass
    return reverse("fleet")


FONTS = (
    "atkinson-hyperlegible-latin-400-normal.woff2",
    "atkinson-hyperlegible-latin-700-normal.woff2",
)


@before_second_step
@require_GET
def font(request, name: str) -> HttpResponse:
    """Only these files, by exact name: nothing typed in a URL reaches the file system."""
    if name not in FONTS:
        return not_found(request)
    data = (HERE / "static" / "fonts" / name).read_bytes()
    response = HttpResponse(data, content_type="font/woff2")
    response["Cache-Control"] = "max-age=86400"
    return response


ICONS = {"favicon.svg": "image/svg+xml", "favicon.ico": "image/x-icon"}  # NouriLoop's Coil
THEMES = ("light", "dark")
THEME_SECONDS = 365 * 24 * 3600


@before_second_step
@require_GET
def icon(request, name: str) -> HttpResponse:
    """Only these files, by exact name."""
    if name not in ICONS:
        return not_found(request)
    response = HttpResponse((HERE / "static" / name).read_bytes(), content_type=ICONS[name])
    response["Cache-Control"] = "max-age=86400"
    return response


def _safe_back(request) -> str:
    """The page the theme was changed from: only a path on this site that exists."""
    wanted = request.POST.get("back", "")
    if wanted.startswith("/") and url_has_allowed_host_and_scheme(
        wanted, allowed_hosts={request.get_host()}, require_https=request.is_secure()
    ):
        try:
            resolve(urlsplit(wanted).path)
            return wanted
        except Resolver404:
            pass
    return reverse("fleet")


@for_viewers
@before_second_step
@require_POST
def theme(request) -> HttpResponse:
    """Light or dark, kept in a cookie of its own and nowhere else, so pages need no script. With
    none chosen, the browser's own setting decides. Anyone may choose, signed in or not."""
    response = HttpResponseRedirect(_safe_back(request))
    chosen = request.POST.get("theme", "")
    if chosen in THEMES:
        response.set_cookie(
            settings.CHECKER_THEME_COOKIE,
            chosen,
            max_age=THEME_SECONDS,
            path="/",
            secure=settings.SESSION_COOKIE_SECURE,
            httponly=True,
            samesite="Lax",  # only a look: kept when someone arrives from a link elsewhere
        )
    else:
        response.delete_cookie(settings.CHECKER_THEME_COOKIE, path="/", samesite="Lax")
    return response


# The guides Help links to, each a file in docs/ (John, 2026-12-26): the ones for people who use
# the tool, not the ones about how it's built.
GUIDES = (
    ("scanner-account", "Setting up a server's account", "what it can do, and how to make it."),
    ("checks", "Checks", "what each one looks for, and how serious it is."),
    ("scoring", "Scoring", "how the estimate is worked out."),
    ("whitelists", "Whitelists", "hiding a finding you've looked at and explained."),
    ("packs", "Threat packs", "how the tool learns about a new attack."),
    ("scheduling", "Scheduled checks", "checking every day, and being told what changed."),
    ("retention", "Retention", "how long evidence is kept, and deleting it."),
    ("advisor", "The AI advisor", "what it does, what it's sent, and turning it on."),
    ("install", "Installing", "what the installer does, updates, and taking it away."),
    ("commands", "Commands", "everything the command line can do."),
    ("security-and-privacy-policy", "Security and privacy policy", "what's collected and kept."),
)
_GUIDES_AT = "https://github.com/john-c-houser-tech/compromise-checker/blob/{}/docs/"


@before_second_step
@require_GET
def help_page(request) -> HttpResponse:
    """Short answers on five topics (decision 7). Open before signing in and at the code step,
    since getting back in is one of them; it holds nothing about any server. The two numbers
    come from the settings for someone signed in, when they can be read: how long evidence is
    kept is no one else's business. Otherwise the text gives the defaults. The guides are this
    version's for them too, and the newest for anyone else, who isn't told the version."""
    guides_at = _GUIDES_AT.format("main")
    try:
        if not templating.fully_signed_in(request):
            raise PermissionError("not signed in")
        guides_at = _GUIDES_AT.format(f"v{__version__}")
        config = load_config(home())
        days = {"retention_days": config.retention_days, "stale_days": config.stale_after_days}
    except Exception:  # noqa: BLE001 - the page reads fine without them
        days = {"retention_days": None, "stale_days": None}
    return render(request, "help.html.j2", {**days, "guides": GUIDES, "guides_at": guides_at})


@before_second_step
@require_GET
def stylesheet(request) -> HttpResponse:
    response = HttpResponse((HERE / "static" / "style.css").read_bytes(), content_type="text/css")
    response["Cache-Control"] = "max-age=3600"
    return response


@before_second_step
@require_http_methods(["GET", "POST"])
def setup_page(request, token: str) -> HttpResponse:
    """Creates the first account, once. An invalid link says nothing about why."""
    if not accounts.setup_token_valid(token):
        return render(request, "problem.html.j2", {"title": "This link isn't valid"}, status=404)
    errors: list[Problem] = []
    username = ""
    if request.method == "POST":
        username = accounts.normal_name(request.POST.get("username", ""))[:150]
        password = request.POST.get("password", "")
        if problem := accounts.name_shape_problem(username):
            errors.append(Problem(problem, "username"))
        again = request.POST.get("password2", "")
        errors.extend(_password_problems(password, again, get_user_model()(username=username)))
        if not errors:
            try:
                with transaction.atomic():  # no account without its line in the record
                    user = accounts.create_first_account(token, username, password)
                    if user is not None:
                        login(request, user, backend="django.contrib.auth.backends.ModelBackend")
                        record(request, "created the first account")
                        confirmed.mark(request, with_code=False)  # the password just chosen
            except Exception:
                request.user = AnonymousUser()  # the error page mustn't look signed in
                raise
            if user is None:
                return render(
                    request, "problem.html.j2", {"title": "This link isn't valid"}, status=404
                )
            return HttpResponseRedirect(reverse("fleet"))
    context = {**_form_problems(errors, PASSWORD_FORM), "username": escape(_shown(username))}
    return render(request, "setup.html.j2", context)


@before_second_step
@require_http_methods(["GET", "POST"])
def join_page(request, token: str) -> HttpResponse:
    """Someone choosing their password from the link they were given."""
    invalid = {"title": "This link isn't valid. Ask whoever gave it to you for a new one."}
    person = accounts.invited(token)
    if person is None:
        return render(request, "problem.html.j2", invalid, status=404)
    errors = []
    if request.method == "POST":
        password = request.POST.get("password", "")
        errors = _password_problems(password, request.POST.get("password2", ""), person)
        if not errors:
            try:
                with transaction.atomic():  # no account in use without its line in the record
                    user = accounts.accept(token, password)
                    if user is not None:
                        login(request, user, backend="django.contrib.auth.backends.ModelBackend")
                        record(request, "joined")
                        confirmed.mark(request, with_code=False)  # the password just chosen
            except Exception:
                request.user = AnonymousUser()  # the error page mustn't look signed in
                raise
            if user is None:
                return render(request, "problem.html.j2", invalid, status=404)
            return HttpResponseRedirect(reverse("fleet"))
    context = {**_form_problems(errors, PASSWORD_FORM), "name": person.get_username()}
    return render(request, "join.html.j2", context, status=400 if errors else 200)


# The boxes of a form that sets a password, in the page's order. A password is never sent back.
PASSWORD_FORM = ("username", "password", "password2", "confirm_password", "confirm_code")


def _password_problems(password: str, again: str, user) -> list[Problem]:
    problems = [Problem(message, "password") for message in _validation_problems(password, user)]
    if password != again:
        problems.append(Problem("The two passwords don't match.", "password2"))
    return problems


def _validation_problems(password: str, user) -> list[str]:
    try:
        validate_password(password, user)
    except ValidationError as exc:
        return list(exc.messages)
    return []


@before_second_step
@require_http_methods(["GET", "POST"])
def login_page(request) -> HttpResponse:
    error = None
    if request.method == "POST":
        username = accounts.normal_name(request.POST.get("username", ""))[:150]
        password = request.POST.get("password", "")
        address = accounts.client_address(request)
        # One message for all of it: a page mustn't say which usernames exist.
        error = "That username and password didn't work."
        if not accounts.begin_login(username, address):
            error = "Too many failed attempts. Wait 15 minutes and try again."
        else:
            user = authenticate(request, username=username, password=password)
            if user is not None:
                accounts.upgrade_password_hash(user, password)  # before the session depends on it
                try:
                    with transaction.atomic():  # no sign-in without its line in the record
                        accounts.clear_failures(username, address)
                        login(request, user)
                        # With a second step to come, this isn't signing in yet.
                        to_come = two_factor.is_on(user) or settings.CHECKER_TWO_FACTOR_REQUIRED
                        words = "password accepted" if to_come else "signed in"
                        record(request, words)
                        # Signing in counts as confirming, for three minutes: with a code to come,
                        # only until one is needed, which is straight away once two-factor is on.
                        confirmed.mark(request, with_code=False)
                except Exception:
                    request.user = AnonymousUser()  # the error page mustn't look signed in
                    raise
                return HttpResponseRedirect(_safe_next(request))
    # One message about the pair: it's linked to neither box, so it says nothing about either.
    # Nothing typed comes back: a password typed in the wrong box would be in the page.
    return render(
        request,
        "login.html.j2",
        {
            **_form_problems((Problem(error),) if error else ()),
            "next": request.GET.get("next", ""),
        },
        status=200 if error is None else 403,
    )


@before_second_step
@require_POST
def logout_page(request) -> HttpResponse:
    if request.user.is_authenticated:  # anyone can post here: only a real sign-out is kept
        record_if_possible(request, "signed out")
    try:
        logout(request)
    except DatabaseError as exc:
        # On a full disk the session's row can't be removed: forget it in this browser, and say so.
        print(f"checker web: session not ended: {type(exc).__name__}", file=sys.stderr)
        request.user = AnonymousUser()
        response = render(
            request,
            "problem.html.j2",
            {
                "title": "You're signed out of this browser only",
                "detail": "The server couldn't save the change, usually because its disk is full,"
                " so anyone holding a copy of this session could still use it for up to 8 hours."
                " Free up space, then change the password with checker web-password to end it.",
            },
            status=503,
        )
        response.delete_cookie(
            settings.SESSION_COOKIE_NAME, samesite=settings.SESSION_COOKIE_SAMESITE
        )
        return response
    return HttpResponseRedirect(reverse("login"))


@before_second_step
@require_http_methods(["GET", "POST"])
@login_required
def two_factor_page(request) -> HttpResponse:
    """The second step, with only a password so far. A form and not an action, like signing in."""
    user = request.user
    if user.is_verified():
        return HttpResponseRedirect(_safe_next(request))
    if not two_factor.is_on(user):
        return HttpResponseRedirect(reverse("two_factor_setup"))
    error = None
    code = request.POST.get("code", "")
    wait = two_factor.minutes_to_wait(user, code) if request.method == "POST" else 0
    if wait:
        error = two_factor.wait_words(wait)
    elif request.method == "POST":
        session = request.session.session_key
        allowed = accounts.begin_confirmation(session)
        device = allowed and two_factor.check_code(user, code)
        if device:
            try:
                with transaction.atomic():  # no sign-in without its line in the record
                    accounts.clear_confirmations(session)
                    otp_login(request, device)
                    request.session.cycle_key()
                    how = "with a recovery code" if two_factor.used_recovery_code(device) else ""
                    record(request, "signed in", detail=how)
                    # The password counts only if it was given in the last minutes, not by a
                    # session left at this step for a while.
                    if confirmed.still_open(request):
                        confirmed.mark(request, with_code=True)
            except Exception:
                request.user = AnonymousUser()  # the error page mustn't look signed in
                raise
            return HttpResponseRedirect(_safe_next(request))
        if not allowed or accounts.confirmations_used_up(session):
            record_if_possible(
                request, "wrong code at sign-in", outcome="refused", detail="signed out"
            )
            logout(request)
            return render(
                request,
                "problem.html.j2",
                {"title": TOO_MANY_WRONG_CODES, "sign_in_again": True},
                status=403,
            )
        record_if_possible(request, "wrong code at sign-in", outcome="refused")
        # Short: read out in full each time. The page and Help say the rest (John, 2026-12-30).
        error = (
            "That code didn't work. Wait for the next one and try again."
            if two_factor.from_the_app(code)
            else "That code didn't work. Check it and try again."  # no next one: a recovery code
        )
    return render(
        request,
        "two_factor.html.j2",
        {
            **_form_problems((Problem(error, "code"),) if error else ()),
            "next": request.POST.get("next") or request.GET.get("next", ""),
            "wrong_code": bool(error and not wait),  # a wait's words already say what it may mean
        },
        status=200 if error is None else 403,
    )


TOO_MANY_WRONG_CODES = "Too many wrong codes, so you've been signed out"


def _setup_page(request, device=None, problems=(), status=200, retry=False) -> HttpResponse:
    """The secret goes out only in answer to the password, never from a page a stolen session can
    just open or get by sending a wrong code."""
    return render(
        request,
        "two_factor_setup.html.j2",
        {
            "required": settings.CHECKER_TWO_FACTOR_REQUIRED,
            **_form_problems(problems),
            "retry": retry,
            "qr": two_factor.qr_code(device) if device else None,
            "secret": two_factor.secret_text(device) if device else None,
        },
        status=status,
    )


@setting_it_up
@login_required
@require_GET
def two_factor_setup(request) -> HttpResponse:
    if two_factor.is_on(request.user):
        return HttpResponseRedirect(reverse("two_factor_manage"))
    return _setup_page(request)


@setting_it_up
@action("started setting up two-factor", consequential=True)
def two_factor_start(request) -> HttpResponse:
    if two_factor.is_on(request.user):
        raise ActionFailed("Two-factor sign-in is already on.")
    return _setup_page(request, two_factor.start(request))


@setting_it_up
@action("turned on two-factor")
def two_factor_turn_on(request) -> HttpResponse:
    """Only the session that gave the password holds a secret to confirm, so no password here."""
    user = request.user
    if two_factor.is_on(user):  # a double-click's other request: the first one did it
        return HttpResponseRedirect(reverse("two_factor_manage"))
    session = request.session.session_key
    allowed = accounts.begin_confirmation(session)
    done = allowed and two_factor.turn_on(request, request.POST.get("code", ""))
    if done:
        accounts.clear_confirmations(session)
        device, codes = done
        otp_login(request, device)
        request.session.cycle_key()
        # The code was given just now; the password counts only if it was given in the last
        # minutes, not when a setup started long ago and left open is finished by someone else.
        if confirmed.still_open(request):
            confirmed.mark(request, with_code=True)
        # Made to set it up before anything else opens: saving the codes is the last step, and
        # the servers come next. Someone who chose to turn it on goes back to Sign-in security.
        then = "servers" if settings.CHECKER_TWO_FACTOR_REQUIRED else ""
        return render(request, "two_factor_codes.html.j2", {"codes": codes, "then": then})
    if two_factor.is_on(user):  # the same, when the two requests crossed
        return HttpResponseRedirect(reverse("two_factor_manage"))
    if not allowed or accounts.confirmations_used_up(session):
        raise ActionFailed(TOO_MANY_WRONG_CODES, sign_out=True)
    if two_factor.pending(request) is None:
        raise ActionFailed(
            "That setup has ended. Go to Sign-in security and start again. If you didn't start"
            " again somewhere else, someone may have your password: ask someone with full access"
            " for a new link, or on the server change it with checker web-password."
        )
    words = (
        "That code didn't work. Check that your phone's clock is right, and try the next one. If"
        " you pressed Get started more than once, only the newest code works: start again and"
        " scan it."
    )
    page = _setup_page(request, problems=(Problem(words, "code"),), status=400, retry=True)
    raise ActionFailed(words, page=page)


def _security_page(
    request, problems=(), changed=False, status: int = 200, form: str = ""
) -> HttpResponse:
    """`form`: "codes_" or "off_" when `problems` are about one of the two-factor forms."""
    user = request.user
    on = two_factor.is_on(user)
    gone = bool(form) and not on  # a two-factor form sent from a page from before it was off
    problems, form = _placed(problems, form, not gone)
    if not form and not gone:
        problems = on_form(problems, PASSWORD_FORM)
    return render(
        request,
        "two_factor_manage.html.j2",
        {
            "on": on,
            "left": two_factor.recovery_codes_left(user),
            "unsaved": two_factor.codes_unsaved(user),
            "code_needed": two_factor.code_needed(request),
            "required": settings.CHECKER_TWO_FACTOR_REQUIRED,
            "problems": problems,
            "errors": beside_fields(problems),
            "problems_for": form,
            "problems_gone": gone,
            "password_changed": changed,
        },
        status=status,
    )


@for_viewers
@login_required
@require_GET
def two_factor_manage(request) -> HttpResponse:
    return _security_page(request, changed="changed" in request.GET)


def _usable_new_password(request) -> None:
    password, again = request.POST.get("password", ""), request.POST.get("password2", "")
    problems = _password_problems(password, again, request.user)
    if problems:
        page = _security_page(request, problems=problems, status=400)
        raise ActionFailed("The new password can't be used.", page=page)


@for_viewers
@action("confirmed it's them", consequential=True)
def confirm_only(request) -> HttpResponse:
    """Only the password, and a code with two-factor on, for a form that can't be carried to the
    page asking for them: back to that form, where nothing asks again for three minutes."""
    return HttpResponseRedirect(_safe_next(request))


@for_viewers
@action(
    "changed their password",
    consequential=True,
    check=_usable_new_password,
    secret=("password", "password2"),
    back="two_factor_manage",
)
def password_change(request) -> HttpResponse:
    """Most people here have no way to the command line, so this has to be a page."""
    user = request.user
    if not accounts.change_own_password(user, request.POST.get("password", "")):
        raise ActionFailed(
            "Your account changed while this was happening, so you've been signed out. If you"
            " clicked twice, the first click may have changed the password: the Activity page"
            " shows what ran.",
            sign_out=True,
        )
    update_session_auth_hash(request, user)  # this session goes on; any other one ends
    two_factor.forget_pending(user)  # a thief may have started one with the old password
    return HttpResponseRedirect(reverse("two_factor_manage") + "?changed=1")


@for_viewers
@action("made new recovery codes", consequential=True)
def two_factor_new_codes(request) -> HttpResponse:
    if not two_factor.is_on(request.user):
        raise ActionFailed("Two-factor sign-in is off, so there are no recovery codes to replace.")
    codes = two_factor.new_recovery_codes(request.user)
    return render(request, "two_factor_codes.html.j2", {"codes": codes})


@for_viewers
@action("said the recovery codes are saved")
def two_factor_codes_saved(request) -> HttpResponse:
    two_factor.mark_codes_saved(request.user)
    if request.POST.get("then") == "servers":
        return HttpResponseRedirect(reverse("fleet") + "?ready=1")
    return say_done(request, "codes-saved")


@for_viewers
@action("turned off two-factor", consequential=True)
def two_factor_turn_off(request) -> HttpResponse:
    two_factor.turn_off(request.user)
    return say_done(
        request,
        "two-factor-off-required" if settings.CHECKER_TWO_FACTOR_REQUIRED else "two-factor-off",
    )


@for_viewers
@login_required
@require_GET
def fleet_page(request) -> HttpResponse:
    tone = request.GET.get("show") or None
    # Servers no longer checked have no group: that list is the same whatever the group.
    group = None if tone == "removed" else request.GET.get("group") or None
    try:
        hosts, problems = read_fleet(home())
    except EvidenceError as exc:  # the tool's own words, and what to do
        return _unavailable(request, str(exc))
    except Exception as exc:  # noqa: BLE001 - whatever it is, a plain page and not a stack trace
        # Details may quote a settings file, secrets included: only the kind goes to the log.
        print(f"checker web: can't read the results: {type(exc).__name__}", file=sys.stderr)
        return _unavailable(request, "A settings file or the evidence key can't be read.")
    try:
        key_unsaved = first_setup.key_unsaved(home())
    except Exception as exc:  # noqa: BLE001 - only a reminder depends on it
        print(f"checker web: can't read the key's state: {type(exc).__name__}", file=sys.stderr)
        key_unsaved = False
    for problem in problems:
        print(f"checker web: threat pack not applied: {visible(problem, 300)}", file=sys.stderr)
    rows = wording.rows_for(hosts)
    # Servers no longer checked, with nothing alarming in their last result, have a filter of
    # their own, so the list, "All" and the answer at the top count the same servers (decision 1,
    # John, 2026-12-12). One removed with an alarming result stays in the list with that result.
    current = [r for r in rows if r.tone != "removed"]
    gone = [r for r in rows if r.tone == "removed"]
    groups = sorted({h.group for h in hosts if h.group})
    tones = [t for t in wording.TONE_NAMES if t != "removed" and any(r.tone == t for r in rows)]
    # The filters narrow the list, never the answer at the top: it's about every server.
    shown = (
        gone
        if tone == "removed"
        # Where the alert strip's link for several servers goes.
        else [
            r
            for r in current
            if r.tone in alerts.URGENT
            and (group is None or r.host.group == group or r.host.removed)
        ]
        if tone == "attention"
        else [
            r
            for r in current
            # A removed host has no group: its bad result shouldn't be filtered out of sight.
            if (group is None or r.host.group == group or r.host.removed)
            and (tone is None or r.tone == tone)
        ]
    )
    title, title_tone = wording.headline(rows)
    # Every server being checked, whatever the filter, as the answer is: how many of each result.
    tally = {t: sum(1 for r in current if r.tone == t) for t in tones}
    counts = [(t, wording.count_name(t, n), n) for t, n in tally.items() if n]
    return render(
        request,
        "fleet.html.j2",
        {
            "counts": counts,
            # Only about servers still being checked: removed ones were removed on purpose.
            "band_tag": wording.BAND_TAGS.get(title_tone)
            if any(r.tone != "removed" for r in rows)
            else None,
            "key_unsaved": key_unsaved,
            # For someone sent here from saving their recovery codes.
            "ready": "ready" in request.GET and two_factor.is_on(request.user),
            "headline": title,
            "headline_tone": title_tone,
            "rows": shown,
            "total": len(rows),
            "current_total": len(current),
            "gone_total": len(gone),
            "threat_problem": bool(problems),
            "group": group,
            "groups": groups,
            "tone": tone,
            # Which result the list is narrowed to, said in its heading: the count that does it
            # is up in the band, out of sight on a phone.
            "shown_name": (
                "Need attention now"
                if tone == "attention"
                else wording.TONE_NAMES.get(tone, "")
                if tone
                else ""
            ),
        },
    )


@for_viewers
@login_required
@require_GET
def host_page(request, name: str) -> HttpResponse:
    """A server's page. Its default view is what happened, in order (U.5b, John, 2026-12-12);
    its findings and their evidence are the other, at /findings. A server with no steps tied
    to findings leads with its findings instead. A filtered link from before U.5b goes to the
    findings, where the filters are."""
    if any(key in request.GET for key in ("severity", "section", "new")):
        target = reverse("host_findings", kwargs={"name": name})
        return HttpResponseRedirect(f"{target}?{request.GET.urlencode()}")
    return _show_server(request, name, "lead")


@for_viewers
@login_required
@require_GET
def host_in_order(request, name: str) -> HttpResponse:
    """What happened, in order, for a server that leads with its findings: its threat windows,
    or steps from "For information" findings only, are still there to see."""
    return _show_server(request, name, "sequence")


@for_viewers
@login_required
@require_GET
def host_findings(request, name: str) -> HttpResponse:
    """A server's findings and the evidence for each: the deep dive (U.5)."""
    return _show_server(request, name, "findings")


def _wrap_choice(request) -> dict:
    """Whether long evidence lines wrap (U.6), from the address, and the switch's own link,
    with the page's other choices kept. The page's other links keep it (`wrapping`)."""
    wrap = request.GET.get("wrap") != "0"
    query = request.GET.copy()
    if wrap:
        query["wrap"] = "0"
    else:
        query.pop("wrap", None)
    encoded = query.urlencode()
    return {
        "wrap": wrap,
        "wrap_url": f"{request.path}?{encoded}" if encoded else request.path,
    }


def _show_server(request, name: str, view: str) -> HttpResponse:
    try:
        found = read_host(home(), name)
    except EvidenceError as exc:
        return _unavailable(request, str(exc))
    except Exception as exc:  # noqa: BLE001 - whatever it is, a plain page and not a stack trace
        print(f"checker web: can't read the results: {type(exc).__name__}", file=sys.stderr)
        return _unavailable(request, "A settings file or the evidence key can't be read.")
    if found is None:
        return not_found(request)
    host, assessment, advice, enabled = found
    details = wording.host_details(assessment)
    asked = request.GET.get("page", "")
    page = int(asked) if re.fullmatch(r"[0-9]{1,6}", asked) else 1
    evidence, why = _evidence_for(name, assessment, page)
    if evidence is not None:
        try:
            details = wording.with_evidence(details, evidence)
        except Exception as exc:  # noqa: BLE001 - the findings show without what they rest on
            print(f"checker web: can't show the evidence: {type(exc).__name__}", file=sys.stderr)
            evidence, why = None, UNREADABLE_EVIDENCE
    if why:
        details["evidence_notes"] = [why]
    details = wording.narrowed(details, request.GET)
    # Opening the page shows the evidence (U.5-2), and the activity record says so.
    shown = "evidence" if evidence is not None else "results"
    record_if_possible(request, f"viewed a server's {shown}", name)
    try:
        can_check = any(h.name == name for h in load_inventory().hosts)
    except Exception:  # noqa: BLE001 - a broken inventory only loses the button here
        can_check = False
    sequence = details.get("sequence") or {}
    leads = bool(sequence.get("leads"))  # a step tied to a finding with a card
    shown = bool(sequence.get("days"))  # steps, or a threat's window, to see in order
    default = "sequence" if leads else "findings"
    if view == "lead":
        view = default
    elif view == "sequence" and not shown:
        view = "findings"
    return render(
        request,
        "host.html.j2",
        {
            "row": wording.row(host),
            "can_check": can_check,
            **details,
            **wording.advice_details(advice, enabled),
            "steps": sequence.get("count", 0),
            "switch": shown,
            "leading": view == default,  # the AI advisor's words go under the view that leads
            "open_item": request.GET.get("open", ""),  # a folded list a link asked to open
            **_wrap_choice(request),
            "any_excerpts": any(
                r.get("excerpts")
                for s in details.get("sections", [])
                for c in s["cards"]
                for r in c["rows"]
            ),
            "view": view,
            "in_order_url": reverse("host" if leads else "host_in_order", kwargs={"name": name}),
            "findings_url": reverse("host_findings", kwargs={"name": name}),
        },
    )


UNREADABLE_EVIDENCE = (
    "This check's evidence can't be shown, so the excerpts, the order of events and the"
    " collection's record of custody are missing."
)


def _evidence_for(
    name: str, assessment: dict | None, page: int = 1
) -> tuple[dict | None, str | None]:
    """What a server's findings rest on, for its page, or None and why not. With no result
    there's nothing to say. A newer check landing between the two reads would put its numbers
    on the other check's findings, so then nothing is shown and a reload sorts it out."""
    if assessment is None:
        return None, None
    try:
        stored = read_evidence(home(), name)
        if stored is not None and stored.get("assessment") == assessment:
            return wording.evidence_details(stored, page), None
    except Exception as exc:  # noqa: BLE001 - the page still shows its findings without it
        print(f"checker web: can't read the evidence: {type(exc).__name__}", file=sys.stderr)
        return None, UNREADABLE_EVIDENCE
    if stored is None or stored.get("assessment") is None:
        return None, UNREADABLE_EVIDENCE  # its newest analysis unreadable: no timing to blame
    return None, (
        "A newer check came in while this page was loading, so its excerpts, order of events"
        " and record of custody aren't shown. Reload the page to see them."
    )


@for_viewers
@login_required
@require_GET
def evidence_page(request, name: str) -> HttpResponse:
    """The evidence is in the server's findings view since U.5-2: an old link goes there."""
    return HttpResponseRedirect(reverse("host_findings", kwargs={"name": name}))


@for_viewers
@login_required
@require_GET
def threats_page(request) -> HttpResponse:
    try:
        stored = read_threats(home())
    except EvidenceError as exc:
        return _unavailable(request, str(exc))
    except Exception as exc:  # noqa: BLE001 - whatever it is, a plain page and not a stack trace
        print(f"checker web: can't read the results: {type(exc).__name__}", file=sys.stderr)
        return _unavailable(request, "A settings file or the evidence key can't be read.")
    return render(
        request, "threats.html.j2", wording.threat_details(stored, request.GET.get("show"))
    )


def _inventory_hosts(request, names: list[str]) -> list:
    """Those of the inventory's hosts named, or all of them if none are. Anything else in `names` is
    dropped: only the inventory decides what a check connects to."""
    hosts = load_inventory().hosts
    return [host for host in hosts if not names or host.name in names]


def _check_plan(request, names: list[str]) -> tuple[list, list, list]:
    """What can go ahead as it is, what needs a password typed, and what can't, and why."""
    ready, asking, blocked = [], [], []
    for host in _inventory_hosts(request, names):
        typed = schedule.needs_typed_password(host)
        problems = manage.check_blockers(host)
        if problems:
            blocked.append((host.name, str(visible(" ".join(problems), 600))))
        elif typed:
            asking.append(host)
        else:
            ready.append(host)
    return ready, asking, blocked


def _unreadable_inventory(request, exc) -> HttpResponse:
    print(f"checker web: can't read the servers: {type(exc).__name__}", file=sys.stderr)
    return _unavailable(request, "The list of servers can't be read.")


def _known_host(name: str) -> bool:
    return bool(name) and any(host.name == name for host in load_inventory().hosts)


def _posted_host(request, **kwargs) -> str:
    return request.POST.get("host", "")


@login_required
@require_GET
def manage_page(request) -> HttpResponse:
    """Read from this machine's files alone: no server is contacted to show this."""
    try:
        rows, groups = manage.rows(home())
    except Exception as exc:  # noqa: BLE001 - whatever it is, a plain page and not a stack trace
        return _unreadable_inventory(request, exc)
    return render(request, "manage.html.j2", {"rows": rows, "groups": groups})


# The server form's fields in the order the page shows them, for the list at the top.
SERVER_FORM = (
    "name",
    "address",
    "port",
    "port_scan",
    "user",
    "account",
    "auth",
    "key_path",
    "password_source",
    "server_password",
    "sudo",
    "group",
    "web_roots",
    "python",
    "prior",
    "confirm_password",
    "confirm_code",
)


def _form_problems(problems, fields=None) -> dict:
    """The list at the top of a form, and the words beside each field. With `fields`, the form's
    fields in the page's order, the list follows it."""
    problems = as_problems(problems)
    if fields is not None:
        problems = on_form(problems, fields)
    return {"problems": problems, "errors": beside_fields(problems)}


def _placed(problems, form: str, present: bool) -> tuple[tuple[Problem, ...], str]:
    """A page's problems with the boxes of `form`, the form that was sent, and where they go: above
    it, or, if it's gone from the page since, at the top and with nothing to link to."""
    problems = as_problems(problems)
    if present:
        return in_form(problems, form), form
    return tuple(Problem(problem.words, label=problem.label) for problem in problems), ""


def _add_form(
    request,
    values=None,
    problems: tuple[Problem, ...] = (),
    status: int = 200,
    ask_same: bool = False,
    same_ticked: bool = False,
    setup: str = "",
):
    """With no `setup`, the question of which set-up fits the server (John, 2026-12-19); with one,
    the short form for it; with "custom", every setting."""
    try:
        groups = manage.group_names(home())
    except Exception as exc:  # noqa: BLE001 - whatever it is, a plain page and not a stack trace
        return _unreadable_inventory(request, exc)
    if setup not in (*manage.SETUPS, "custom"):
        setup = ""
    if setup in manage.SETUPS and {p.field for p in as_problems(problems)} & manage.hidden_by(
        setup
    ):
        setup = "custom"  # what's wrong is in a box the short form hasn't got
    key = first_setup.key_path_if_made(home())
    if values is None:
        values = manage.setup_form(setup, key) if setup in manage.SETUPS else manage.blank_form(key)
    context = {
        "setup": setup,
        "has_key": bool(key),
        "values": manage.for_the_page(values),
        **_form_problems(problems, SERVER_FORM),
        "ask_same": ask_same,
        "same_ticked": same_ticked,
        "groups": manage.groups_for_the_page(groups),
        "code_needed": two_factor.code_needed(request),
    }
    return render(request, "manage_add.html.j2", context, status=status)


@login_required
@require_GET
def manage_add(request) -> HttpResponse:
    return _add_form(request, setup=request.GET.get("setup", ""))


def _server_page(
    request,
    name: str,
    values=None,
    version=None,
    problems: tuple[Problem, ...] = (),
    key_problems=(),
    offer=None,
    remove_problems=(),
    status=200,
    pasted="",
    agent_key_problem="",
):
    try:
        host = load_inventory().get(name)
    except KeyError:  # removed meanwhile: asking a server for its key takes a while
        raise ActionFailed(GONE) from None
    try:
        earlier = manage.has_results(home(), name)
    except Exception as exc:  # noqa: BLE001 - only a link depends on it
        print(f"checker web: can't read the results: {type(exc).__name__}", file=sys.stderr)
        earlier = False
    trusted = manage.trust_of(host)
    context = {
        "host": host,
        "values": manage.for_the_page(values if values is not None else manage.form_of(host)),
        "version": version or host.version(),
        # The name isn't on this form: a problem with it is only listed.
        **_form_problems(problems, [field for field in SERVER_FORM if field != "name"]),
        # The other two forms' boxes start with their names, so one list of words beside them.
        "key_problems": in_form(as_problems(key_problems), "key_"),
        "remove_problems": in_form(as_problems(remove_problems), "remove_"),
        "offer": offer,
        # A browser sends a box's lines ending \r\n: shown as lines, not as escapes.
        "pasted": escape(_shown(pasted.replace("\r\n", "\n")))
        if len(pasted) <= manage.LONGEST_PASTE
        else "",
        "replace_ticked": bool(pasted) and request.POST.get("replace") == "on",
        "stops": schedule.host_problems_in_plain_words(host),
        "earlier": earlier,
        "groups": manage.groups_for_the_page(manage.group_names(home())),
        "code_needed": two_factor.code_needed(request),
        "trusted": trusted,
        "connect": _connect_box(request, host, trusted, offer),
        "password_box": _password_box(host),
        "agent_key_errors": {"agent_key": agent_key_problem} if agent_key_problem else {},
    }
    context["errors"] = beside_fields(
        [*context["problems"], *context["key_problems"], *context["remove_problems"]]
    )
    return render(request, "manage_server.html.j2", context, status=status)


def _password_box(host) -> dict | None:
    """For a server set to use a saved password: whether there is one, so the page can say so and
    take one. None for any other server."""
    if not (host.needs_password() and host.password_source == "saved"):  # noqa: S105
        return None
    try:
        return {"saved": credentials.saved_password(host, home()) is not None, "unreadable": False}
    except credentials.SavedPasswordsUnreadable:
        return {"saved": False, "unreadable": True}


def _connect_box(request, host, trusted: str, offer) -> dict | None:
    """A server not confirmed yet gets its setup commands on its own page, and one box for what
    they print at the end, which confirms it. Where the commands can't be made for it, the box
    says why and what to change, and the page offers asking the server for its key instead. None
    once confirmed, and for a key that changed."""
    if trusted != "none" or (offer and offer["status"] == "changed"):
        return None
    typed = (request.GET.get("from", "") or request.POST.get("from", "")).strip()
    where = _where(request, typed)
    connect = first_setup.commands_for(home(), host, typed if where == "only" else "")
    suits = connect["public"] and connect["plain_account"] and connect["usable_python"]
    if not suits:  # whatever was typed: the commands aren't for this server, and it says why
        return {**connect, "unsuited": True, "takes_password": False}
    # The password chosen on the server is typed back with what the commands printed (John's
    # mockups, 2026-12-19): a server set to be asked each time has nothing to keep.
    connect["takes_password"] = (
        connect["kind"] == "new-password" and host.password_source == "saved"  # noqa: S105
    )
    if where == "only" and not typed:
        connect["from_problem"] = NO_FROM
    # Step 1, where it may sign in from, until that's chosen and fits; then step 2, the commands.
    connect["where"] = where
    again = request.method == "GET" and request.GET.get("step") == "1"  # its Change link
    connect["step"] = 2 if where and not connect["from_problem"] and not again else 1
    if connect["step"] == 1:
        suggested = where_from.suggestion(host.address, host.port)
        connect["behind_router"] = suggested["behind_router"]
        # A box sent empty stays empty: what someone cleared isn't filled in again behind them.
        sent = "from" in request.GET or "from" in request.POST
        connect["box"] = connect["typed_from"] if sent else suggested["address"]
        connect["lookup_site"] = where_from.LOOKUP_SITE
        connect["lookup_problem"] = getattr(request, "lookup_problem", "")
        connect["source_note"] = _source_note(request, host, typed, sent, suggested)
    connect["any_key_command"] = manage.ANY_KEY_COMMAND
    return connect


def _source_note(request, host, typed: str, sent: bool, suggested) -> str:
    """The words beside the box saying where what's in it came from, or why it's empty: only
    when they're true of what the page shows."""
    if sent:
        found = typed and request.GET.get("found") == "1"
        return (
            f"Filled in by {where_from.LOOKUP_SITE}, if you pressed Find it for me: the address it"
            " saw this machine coming from."
            if found
            else ""
        )
    why = suggested["why"]
    if why == "routed":
        return f"Filled in for you: the address this machine uses to reach {host.address}."
    if why == "network6":
        # The /64, said as what it lets in (John, 2026-12-19).
        return (
            "Filled in for you: the network this machine is on. Any machine on that network can"
            " use the key, because this machine's own IPv6 address changes now and then."
        )
    if why == "unresolved":
        return (
            f"{host.address} couldn't be looked up just now, so the address it sees can't be"
            " filled in for you."
        )
    if why == "several":
        return (
            f"{host.address} has several addresses, and this machine reaches them from different"
            " addresses of its own, so which one it sees can't be filled in for you."
        )
    if why == "router":
        return (
            "This machine is behind a router, so the address your servers see can't be filled in"
            " for you. If the server is on this machine's own network, type this machine's address"
            " on that network instead."
        )
    return ""


NO_FROM = "Type the address it connects from, or choose From any address."


def _where(request, typed: str) -> str:
    """ "only" or "any" once step 1 is answered, else "". Pasting back what the commands printed
    sends the answer with it; any other form (Settings refused, say) hasn't answered it, so it's
    asked, rather than taken to be from any address."""
    chosen = request.GET.get("where", "") or request.POST.get("where", "")
    if chosen in ("only", "any"):
        return chosen
    return "only" if typed else ""


@login_required
@require_GET
def manage_server(request) -> HttpResponse:
    name = request.GET.get("host", "")
    try:
        if not _known_host(name):
            return not_found(request)
        return _server_page(request, name)
    except Exception as exc:  # noqa: BLE001 - whatever it is, a plain page and not a stack trace
        return _unreadable_inventory(request, exc)


CANT_MANAGE = "That couldn't be done: the list of servers or the evidence store can't be written."
CANT_CHANGE_SETTINGS = "That couldn't be done: the settings or the evidence store can't be written."
GONE = "That server isn't in the list of servers any more."
MANAGE_FAILURES = (
    OSError,
    *DATABASE_ERRORS,
    yaml.YAMLError,
    InvalidSettings,
    EvidenceError,
    UnicodeError,
)


def _posted_name(request, **kwargs) -> str:
    return request.POST.get("name", "")


def _add_form_again(request) -> str:
    """Where a form with a typed server password goes back to once the person has confirmed: its
    own short form, to type it again, since it's never carried to the page that asks."""
    setup = request.POST.get("setup", "")
    known = setup in (*manage.SETUPS, "custom")
    return reverse("manage_add") + (f"?{urlencode({'setup': setup})}" if known else "")


NO_SERVER_PASSWORD = Problem(
    "type its password, or choose to be asked for it each time", "server_password", "Its password"
)


@action(
    "added a server",
    consequential=True,
    target=_posted_name,
    secret=("server_password",),
    back=_add_form_again,
)
@sensitive_post_parameters("server_password", "confirm_password")
def server_add(request) -> HttpResponse:
    """Password again: every later check connects to what this names, as root. A set-up's own
    settings are its own, whatever the form sent. An existing account's password, typed on its
    short form, is saved once the server is on the list, and only while it is (John,
    2026-12-19)."""
    values = manage.form_values(request.POST)
    typed = request.POST.get("server_password", "")
    setup = request.POST.get("setup", "")
    try:
        host = manage.host_from_form(_as_its_set_up(request.POST, setup))
        to_save = setup == "existing-account" and host.password_source == "saved"  # noqa: S105
        if to_save and not typed:
            raise manage.FormProblem(problems=[NO_SERVER_PASSWORD])
        manage.add(home(), host, same_server=request.POST.get("same_server") == "on")
        request.action_detail = manage.settings_in_words(host)
    except manage.FormProblem as exc:
        words = visible(str(exc), 800)
        same = isinstance(exc, manage.EarlierResults)
        page = _add_form(request, values, exc.problems, 400, ask_same=same, setup=setup or "custom")
        raise ActionFailed(words, page=page) from None
    except MANAGE_FAILURES as exc:
        print(f"checker web: adding a server failed: {type(exc).__name__}", file=sys.stderr)
        raise ActionFailed(CANT_MANAGE) from None
    if to_save:
        try:
            saved = credentials.save_if_listed(host, typed, home())
        except (OSError, credentials.SavedPasswordsUnreadable) as exc:
            print(f"checker web: saving a password failed: {type(exc).__name__}", file=sys.stderr)
            saved = False
        if not saved:  # or its settings changed meanwhile. Added all the same, and said so.
            return say_done(request, "server-added-no-password", host=host.name)
    return say_done(request, "server-added", host=host.name)


def _as_its_set_up(post, setup: str):
    """The form as sent, with what a set-up decides put back as that set-up has it: its short form
    carries those in hidden fields, and anything else sent for them doesn't count."""
    if setup not in manage.SETUPS:
        return post
    fixed = manage.setup_form(setup, first_setup.key_path_if_made(home()) or "")
    post = post.copy()
    for field in manage.hidden_by(setup):
        post[field] = fixed[field]
    return post


def _forget_unless_used(host) -> None:
    """Its saved password deleted, unless a server still on the list uses it. ActionFailed, after
    the change it follows, when that can't be done: the policy says it's deleted."""
    try:
        credentials.forget_unless_used(host, home())
    except (OSError, credentials.SavedPasswordsUnreadable) as exc:
        print(f"checker web: deleting a password failed: {type(exc).__name__}", file=sys.stderr)
        raise ActionFailed(STILL_SAVED) from None


STILL_SAVED = (
    "That was done, but the server's saved password couldn't be deleted from this machine: the"
    " file of saved passwords can't be written. Fix that, then remove the server's entry from it."
)


@action("asked which address this machine connects from", target=_posted_host)
def server_find_address(request) -> HttpResponse:
    """Find it for me: one request to an outside site, only when someone asks, for the address
    this machine connects from as the internet sees it. Back to step 1 with it in the box."""
    name = _listed(request)
    try:
        host = load_inventory().get(name)
    except KeyError:  # taken off the list since the look above
        raise ActionFailed(GONE) from None
    found = where_from.targets(host.address, host.port)
    if not found or any(target.version != 4 for target in found):
        # It answers with an IPv4 address, which an IPv6 connection wouldn't come from; and for
        # a name that can't be looked up just now, which it would be isn't known.
        request.lookup_problem = (
            f"Find it for me only finds IPv4 addresses, and {host.address} is reached over IPv6."
            " Type this machine's IPv6 address or network instead."
            if found
            else f"{host.address} couldn't be looked up just now, so Find it for me can't tell"
            " which address it would see. Type the address instead, or try again in a moment."
        )
        raise ActionFailed(request.lookup_problem, page=_server_page(request, name, status=400))
    try:
        seen = where_from.ask_outside()
    except where_from.LookupFailed as exc:
        print(f"checker web: asking for this machine's address failed: {exc}", file=sys.stderr)
        words = (
            f"{where_from.LOOKUP_SITE} couldn't be asked just now. Type the address instead: a"
            ' "what is my IP" site opened on this machine shows it.'
        )
        request.lookup_problem = words  # said on step 1, beside the button
        raise ActionFailed(words, page=_server_page(request, name, status=400)) from None
    request.action_detail = f"asked {where_from.LOOKUP_SITE}"
    query = urlencode({"host": name, "from": seen, "found": "1", "step": "1"})
    return HttpResponseRedirect(f"{reverse('manage_server')}?{query}#connect-title")


def _server_page_again(request) -> str:
    return f"{reverse('manage_server')}?{urlencode({'host': request.POST.get('host', '')})}"


def _connect_step_again(request) -> str:
    """Back to step 2 of Connect, with its where-from answer: not step 1, which would look like
    starting again after the commands had run."""
    posted = {key: request.POST.get(key, "") for key in ("host", "where", "from")}
    return f"{reverse('manage_server')}?{urlencode(posted)}#connect-title"


@action(
    "saved a server's password",
    consequential=True,
    target=_posted_host,
    secret=("server_password",),
    back=_server_page_again,
)
@sensitive_post_parameters("server_password", "confirm_password")
def server_password_save(request) -> HttpResponse:
    """The password a check gives sudo, or signs in with, saved so scheduled checks can run: in a
    file only this tool's account can read, beside its key (John, 2026-12-19). It's never shown
    again, and the record says only that it was saved."""
    name = _listed(request)
    try:
        host = load_inventory().get(name)
    except KeyError:
        raise ActionFailed(GONE) from None
    if not (host.needs_password() and host.password_source == "saved"):  # noqa: S105
        raise ActionFailed("That server isn't set to use a saved password, so nothing was saved.")
    typed = request.POST.get("server_password", "")
    if not typed:
        raise ActionFailed("There was no password to save, so nothing was saved.")
    try:
        listed = credentials.save_if_listed(host, typed, home())
    except (OSError, credentials.SavedPasswordsUnreadable) as exc:
        print(f"checker web: saving a password failed: {type(exc).__name__}", file=sys.stderr)
        raise ActionFailed("That couldn't be done: the saved passwords can't be written.") from None
    if not listed:
        raise ActionFailed("That server's settings changed meanwhile, so nothing was saved.")
    request.action_detail = "saved; the password isn't recorded"
    return say_done(request, "server-password", host=name)


def _listed(request) -> str:
    name = request.POST.get("host", "")
    try:
        known = _known_host(name)
    except Exception as exc:  # noqa: BLE001 - whatever it is, words and not a stack trace
        print(f"checker web: can't read the servers: {type(exc).__name__}", file=sys.stderr)
        raise ActionFailed("The list of servers can't be read.") from None
    if not known:
        raise ActionFailed("That server isn't in the list of servers.")
    return name


@action("changed a server's settings", consequential=True, target=_posted_host)
def server_change(request) -> HttpResponse:
    """Password again: its group, for one, decides which rules hide its findings."""
    name = _listed(request)
    values = manage.form_values(request.POST)
    try:
        before = load_inventory().get(name)
        version = request.POST.get("version", "")
        changed = manage.change(home(), name, request.POST, version)
    except manage.ChangedMeanwhile as exc:
        # The settings as they are now, so saving again can't undo what someone else did unseen.
        words = str(exc)
        page = _server_page(request, name, problems=exc.problems, status=400)
        raise ActionFailed(words, page=page) from None
    except manage.FormProblem as exc:
        # What they typed, against what they started from: if that's old, saving again is refused.
        words = visible(str(exc), 800)
        page = _server_page(
            request, name, values=values, version=version, problems=exc.problems, status=400
        )
        raise ActionFailed(words, page=page) from None
    except KeyError:
        raise ActionFailed(GONE) from None
    except MANAGE_FAILURES as exc:
        print(f"checker web: changing a server failed: {type(exc).__name__}", file=sys.stderr)
        raise ActionFailed(CANT_MANAGE) from None
    request.action_detail = manage.changes_in_words(changed)
    if before.password_source == "saved":  # noqa: S105 - a source name
        # For one account at one address and port: once the settings point elsewhere, or stop
        # using it, it isn't kept for a server that may now be someone else's.
        _forget_unless_used(before)
    return say_done(request, "server-changed" if changed else "server-unchanged", host=name)


@action(
    "set the key a server's setup commands install",
    consequential=True,
    target=_posted_host,
    secret=("agent_key",),  # what was pasted may be a private key by mistake: never shown again
    back=_connect_step_again,
)
def server_agent_key(request) -> HttpResponse:
    """For a server signing in with an SSH agent, the public half of the agent's key, pasted, so
    the setup commands can install it (step 5, John, 2026-12-19). Password again: the commands
    install whatever key is set here, so whoever sets it decides who can sign in to the server."""
    name = _listed(request)
    try:
        public = first_setup.pasted_public_key(request.POST.get("agent_key", ""))
    except ValueError as exc:
        words = str(exc)
        raise ActionFailed(
            words, page=_server_page(request, name, status=400, agent_key_problem=words)
        ) from None
    try:
        host = load_inventory().get(name)
        if host.auth != "agent":
            raise ActionFailed("This server doesn't sign in with an SSH agent, so no key was set.")
        settings_change_host(home(), host.model_copy(update={"agent_key": public}), host.version())
    except KeyError:
        raise ActionFailed(GONE) from None
    except HostChangedMeanwhile:
        raise ActionFailed(
            "Its settings changed meanwhile, so the key wasn't set. Paste it again."
        ) from None
    except MANAGE_FAILURES as exc:
        print(f"checker web: changing a server failed: {type(exc).__name__}", file=sys.stderr)
        raise ActionFailed(CANT_MANAGE) from None
    request.action_detail = f"key {first_setup.fingerprint_of(public)}"
    return HttpResponseRedirect(_connect_step_again(request))  # a different key: still step 2


@action("removed a server", consequential=True, target=_posted_host)
def server_remove(request) -> HttpResponse:
    name = _listed(request)
    try:
        host = load_inventory().get(name)
        request.action_detail = manage.settings_in_words(host)
        remove_host(home(), name)
    except KeyError:
        raise ActionFailed(GONE) from None
    except credentials.PasswordNotDeleted as exc:
        print(f"checker web: deleting a password failed: {exc}", file=sys.stderr)
        raise ActionFailed(STILL_SAVED) from None
    except MANAGE_FAILURES as exc:
        print(f"checker web: removing a server failed: {type(exc).__name__}", file=sys.stderr)
        raise ActionFailed(CANT_MANAGE) from None
    return say_done(request, "server-removed")


def _key_offered(request, name: str):
    """(host, what it offers), or the server's page saying why it couldn't be asked."""
    try:
        host = load_inventory().get(name)
    except KeyError:
        raise ActionFailed(GONE) from None
    try:
        return host, manage.ask_for_key(host)
    except manage.KeyUnavailable as exc:
        words = visible(str(exc), 800)
        pasted = request.POST.get("pasted", "")  # kept: what was pasted can be sent again
        page = _server_page(request, name, key_problems=words, status=400, pasted=pasted)
        raise ActionFailed(words, page=page) from None


@action("asked a server for its host key", target=_posted_host)
def server_key_ask(request) -> HttpResponse:
    """A POST, though it changes nothing here: it makes this machine contact a server, which a link
    on someone else's page mustn't be able to do."""
    name = _listed(request)
    _, check = _key_offered(request, name)
    return _server_page(request, name, offer=manage.offer_of(check))


@action(
    "trusted a server's host key",
    consequential=True,
    target=_posted_host,
    secret=("server_password", "server_password2"),
    back=_connect_step_again,
)
@sensitive_post_parameters("server_password", "server_password2", "confirm_password")
def server_key_trust(request) -> HttpResponse:
    """The key is fetched again, and has to be the one the person pasted from the server itself:
    what a page showed them proves nothing, since whoever is in the middle would have sent that.
    For a new account with a sudo password, the password chosen on the server comes with it: kept
    here, or the server set to ask each time."""
    name = _listed(request)
    host, check = _key_offered(request, name)
    pasted = request.POST.get("pasted", "")
    keep = _password_kept(request, host, name, pasted)
    try:
        wrote = manage.trust(host, check, pasted, request.POST.get("replace") == "on")
    except manage.FormProblem as exc:
        words = visible(str(exc), 800)
        offer = manage.offer_of(check)
        page = _server_page(
            request, name, key_problems=exc.problems, offer=offer, status=400, pasted=pasted
        )
        # Only its start: the Activity page shows this, and the whole of it could be pasted.
        said = f"{words} It offered a key starting {check.fingerprint[:15]}."
        raise ActionFailed(said, page=page) from None
    except OSError as exc:
        print(f"checker web: trusting a key failed: {type(exc).__name__}", file=sys.stderr)
        raise ActionFailed(CANT_MANAGE) from None
    request.action_detail = check.fingerprint + ("" if wrote else ": already trusted")
    if keep == "saved":
        try:
            listed = credentials.save_if_listed(host, request.POST["server_password"], home())
        except (OSError, credentials.SavedPasswordsUnreadable) as exc:
            print(f"checker web: saving a password failed: {type(exc).__name__}", file=sys.stderr)
            listed = False
        if not listed:
            raise ActionFailed(
                "The server's key is trusted, but its password couldn't be saved. Save it under"
                " Its password on the server's page."
            )
        request.action_detail += "; its password saved, and not recorded"
    elif keep == "ask":
        try:
            settings_change_host(home(), host.model_copy(update={"password_source": "prompt"}),
                                 host.version())  # fmt: skip
        except (HostChangedMeanwhile, KeyError):
            raise ActionFailed(
                "The server's key is trusted, but its settings changed meanwhile, so it wasn't set"
                " to ask for the password. Change that in its settings."
            ) from None
        except OSError as exc:
            print(f"checker web: changing a server failed: {type(exc).__name__}", file=sys.stderr)
            raise ActionFailed(
                "The server's key is trusted, but it couldn't be set to ask for the password: the"
                " list of servers can't be written. Change that in its settings."
            ) from None
        request.action_detail += "; set to ask for its password each time"
        _forget_unless_used(host)  # one saved earlier, as server_change does
    return say_done(request, "server-confirmed", host=name)


def _password_kept(request, host, name: str, pasted: str) -> str:
    """What to do with the password typed with what the commands printed: "saved", "ask", or ""
    where the page didn't ask. Refused before the key is trusted, so nothing is half done."""
    if request.POST.get("keep") not in ("saved", "ask"):
        return ""
    if not (
        first_setup.kind_of(host) == "new-password" and host.password_source == "saved"  # noqa: S105 - a source name
    ):
        return ""  # the page that sent it is older than the server's settings
    keep = request.POST["keep"]
    if keep != "saved":
        return keep
    typed = request.POST.get("server_password", "")
    box = _password_box(host)
    if box and box["unreadable"]:
        words = "The saved passwords on this machine can't be read, so none can be saved now."
        field = ""
    elif not typed:
        words = "Type the password chosen on the server, or choose to be asked each time."
        field = "server_password"
    elif typed != request.POST.get("server_password2", ""):
        # A wrong one saved would fail every check's sudo, each failure a line in its logs.
        words = "The two passwords typed here weren't the same. Type it in both boxes again."
        field = "server_password2"
    else:
        return keep
    page = _server_page(request, name, key_problems=(Problem(words, field),), status=400,
                        pasted=pasted)  # fmt: skip
    raise ActionFailed(words, page=page)


def _posted_person(request, **kwargs) -> str:
    return request.POST.get("name", "")


def _people_page(
    request, problems=(), link: str = "", link_for: str = "", status: int = 200, typed=False
) -> HttpResponse:
    """`typed`: the problems are a refused invitation's, and what it held is shown again."""
    rows = accounts.people()
    me = request.user.get_username()
    for row in rows:
        row["me"] = row["name"] == me
    return render(
        request,
        "manage_people.html.j2",
        {
            "rows": [row for row in rows if not row["removed"]],
            "removed": [row["name"] for row in rows if row["removed"]],
            **_form_problems(problems, ("name", "access", "confirm_password", "confirm_code")),
            "typed_name": escape(request.POST.get("name", "")) if typed else "",
            "typed_access": request.POST.get("access", "") if typed else "",
            "link": escape(link),  # whole: the pages' filter for server text would cut a long one
            "link_for": link_for,
            "code_needed": two_factor.code_needed(request),
            "only_this_machine": not settings.CHECKER_TWO_FACTOR_REQUIRED,
        },
        status=status,
    )


def _person_refused(request, exc: accounts.PersonProblem, field: str = "") -> ActionFailed:
    words = str(exc)
    page = _people_page(request, (Problem(words, field),), status=400, typed=bool(field))
    return ActionFailed(words, page=page)


def _join_link(request, token: str) -> str:
    """The address people use, which behind a proxy this request's own can't say."""
    path = reverse("join", kwargs={"token": token})
    public = settings.CHECKER_PUBLIC_URL
    return f"{public.rstrip('/')}{path}" if public else request.build_absolute_uri(path)


@login_required
@require_GET
def manage_people(request) -> HttpResponse:
    return _people_page(request)


def _person_page(request, name: str, problems=(), form: str = "") -> HttpResponse | None:
    """None if there's no such person to show. `form`: whose boxes `problems` are about."""
    row = next((row for row in accounts.people() if row["name"] == name), None)
    if row is None or row["removed"] or name == request.user.get_username():
        return None
    row["form_name"] = escape(name)  # the pages' filter for server text would change it
    found = in_form(as_problems(problems), form)
    if form == "access_" and (request.POST.get("access") == "full") == row["full"]:
        # Already as asked: the form now offers the opposite, which mustn't pass unremarked.
        now = "They already have full access" if row["full"] else "They're already view only"
        found = (Problem(f"{now}: someone changed it since this page opened."), *found)
    context = {
        "row": row,
        "code_needed": two_factor.code_needed(request),
        **{f"{part}_problems": found if part == form.rstrip("_") else () for part in PERSON_FORMS},
        "errors": beside_fields(found),
    }
    return render(request, "manage_person.html.j2", context)


PERSON_FORMS = ("access", "link", "remove")


@login_required
@require_GET
def manage_person(request) -> HttpResponse:
    page = _person_page(request, request.GET.get("name", ""))
    return page or HttpResponseRedirect(reverse("manage_people"))


def _usable_new_name(request) -> None:
    problem = accounts.new_name_problem(accounts.normal_name(request.POST.get("name", "")))
    if problem:
        page = _people_page(request, (Problem(problem, "name"),), status=400, typed=True)
        raise ActionFailed(problem, page=page)


@action(
    "invited someone",
    consequential=True,
    target=_posted_person,
    check=_usable_new_name,
)
def person_invite(request) -> HttpResponse:
    name = accounts.normal_name(request.POST.get("name", ""))
    full = request.POST.get("access") == "full"
    try:
        token = accounts.invite(request.user, name, full)
    except accounts.PersonProblem as exc:
        raise _person_refused(request, exc, "name") from None
    request.action_detail = "full access" if full else "view only"
    return _people_page(request, link=_join_link(request, token), link_for=name)


@action(
    "changed someone's access",
    consequential=True,
    target=_posted_person,
)
def person_access(request) -> HttpResponse:
    full = request.POST.get("access") == "full"
    try:
        accounts.set_access(request.user, request.POST.get("name", ""), full)
    except accounts.PersonProblem as exc:
        raise _person_refused(request, exc) from None
    request.action_detail = "now full access" if full else "now view only"
    return say_done(request, "access-full" if full else "access-view")


@action(
    "made a new sign-in link",
    consequential=True,
    target=_posted_person,
)
def person_new_link(request) -> HttpResponse:
    name = request.POST.get("name", "")
    try:
        token = accounts.new_link(request.user, name)
    except accounts.PersonProblem as exc:
        raise _person_refused(request, exc) from None
    return _people_page(request, link=_join_link(request, token), link_for=name)


@action("removed someone", consequential=True, target=_posted_person)
def person_remove(request) -> HttpResponse:
    try:
        accounts.remove(request.user, request.POST.get("name", ""))
    except accounts.PersonProblem as exc:
        raise _person_refused(request, exc) from None
    return say_done(request, "person-removed")


def _threats_page(request, outcome=None, problems=(), status: int = 200, form: str = ""):
    """`form`: whose boxes `problems` are about, since each update has its own forms."""
    found = threat_updates.overview(home())
    found["unusable"] = found.pop("problems")
    shown = {"", *(f"retire_{pack.id}_" for pack in found["packs"])}
    shown |= {f"back_{held}_" for held, _ in found["held"]}
    problems, form = _placed(problems, form, form in shown)
    context = {
        **found,
        "outcome": outcome,
        "problems": problems,
        "errors": beside_fields(problems),
        "problems_for": form,
        # What a refused form held, to show again, unchanged by the pages' filter.
        "typed_reason": escape(_shown(request.POST.get("reason", ""))) if problems else "",
        "code_needed": two_factor.code_needed(request),
    }
    return render(request, "manage_threats.html.j2", context, status=status)


@login_required
@require_GET
def manage_threats(request) -> HttpResponse:
    """Read from this machine's files alone: asking for updates is its own action."""
    try:
        return _threats_page(request)
    except Exception as exc:  # noqa: BLE001 - whatever it is, a plain page and not a stack trace
        print(f"checker web: can't read the updates: {type(exc).__name__}", file=sys.stderr)
        return _unavailable(request, "The settings, servers or threat updates can't be read.")


@action("asked for threat updates")
def threats_pull(request) -> HttpResponse:
    """A POST, since it makes this machine contact the source. No password: it takes only what's
    signed by a trusted key, from the one source the settings name, and a stolen session gets
    nothing from it, like starting a check."""
    try:
        outcome = threat_updates.pull_now(home())
    except threat_updates.UpdateProblem as exc:
        words = "The updates couldn't be fetched, so nothing more was added."
        said = visible(f"{words} {exc}", 800)
        if exc.done:  # it may have stopped using something first, which has to be said
            words = f"{words} Before that: {exc.done['summary']}."
        try:
            page = _threats_page(request, outcome=exc.done, problems=said, status=400)
        except Exception:  # noqa: BLE001 - the words are what matter
            page = render(request, "problem.html.j2", {"title": said}, status=400)
        raise ActionFailed(words, page=page) from None
    request.action_detail = outcome["summary"]
    try:
        return _threats_page(request, outcome=outcome)
    except Exception as exc:  # noqa: BLE001 - it did happen: a plain page, and the record says so
        print(f"checker web: can't show the updates: {type(exc).__name__}", file=sys.stderr)
        return _unavailable(request, "The updates were fetched, but the settings can't be read.")


def _posted_pack(request, **kwargs) -> str:
    return request.POST.get("pack", "")


def _threat_refused(request, form: str, exc, words):
    """The page again, with the problem above the form that was sent, or None if it can't be."""
    pack = request.POST.get("pack", "")
    try:
        found = (Problem(words, exc.field),)
        return _threats_page(request, problems=found, status=400, form=f"{form}{pack}_")
    except Exception:  # noqa: BLE001 - the words are what matter
        return None


@action(
    "retired a threat update",
    consequential=True,
    target=_posted_pack,
)
def threat_retire(request) -> HttpResponse:
    """Password again: what it looks for stops being looked for, on every server."""
    try:
        threat_updates.retire_by_hand(
            home(),
            request.POST.get("pack", ""),
            request.POST.get("reason", ""),
            request.user.get_username(),
        )
    except threat_updates.UpdateProblem as exc:
        words = visible(str(exc), 800)
        raise ActionFailed(words, page=_threat_refused(request, "retire_", exc, words)) from None
    request.action_detail = " ".join(request.POST.get("reason", "").split())
    return say_done(request, "threat-stopped")


@action("put back a threat update", consequential=True, target=_posted_pack)
def threat_put_back(request) -> HttpResponse:
    try:
        threat_updates.put_back_by_hand(home(), request.POST.get("pack", ""))
    except threat_updates.UpdateProblem as exc:
        words = visible(str(exc), 800)
        raise ActionFailed(words, page=_threat_refused(request, "back_", exc, words)) from None
    return say_done(request, "threat-back")


def _rule_page(
    request, scope: str, problems=(), status: int = 200, typed: bool = False
) -> HttpResponse:
    """`typed`: show what the refused form held, if the rule is still the one it was showing.
    If it changed meanwhile, saving that again would undo someone else's change."""
    found = threat_updates.rule_form(home(), scope)
    if found is None:
        return not_found(request)
    if typed and escape(request.POST.get("current", "")) == found["current"]:
        found["rule_kind"] = request.POST.get("rule_kind", found["rule_kind"])
        ticked = set(request.POST.getlist("ids"))
        for choice in found["choices"]:
            choice["ticked"] = choice["id"] in ticked
    fields = [
        "rule_kind",
        *(["ids"] if found["choices"] else []),
        "confirm_password",
        "confirm_code",
    ]
    context = {
        **found,
        **_form_problems(problems, fields),
        "code_needed": two_factor.code_needed(request),
    }
    return render(request, "manage_rule.html.j2", context, status=status)


@login_required
@require_GET
def threat_rule_page(request) -> HttpResponse:
    try:
        return _rule_page(request, request.GET.get("for", "all"))
    except Exception as exc:  # noqa: BLE001 - whatever it is, a plain page and not a stack trace
        return _unreadable_inventory(request, exc)


def _posted_scope(request, **kwargs) -> str:
    return request.POST.get("for", "")


@action(
    "changed which threat updates apply",
    consequential=True,
    target=_posted_scope,
)
def threat_rule_save(request) -> HttpResponse:
    """Password again: keeping an update off a server stops it being looked for there."""
    scope = request.POST.get("for", "")
    try:
        request.action_detail = threat_updates.save_rule(home(), scope, request.POST)
    except threat_updates.UpdateProblem as exc:
        words = visible(str(exc), 800)
        try:  # what was chosen stays, unless the rule changed meanwhile
            found = (Problem(words, exc.field),)
            page = _rule_page(request, scope, problems=found, status=400, typed=True)
        except Exception:  # noqa: BLE001 - the words are what matter
            page = None
        if page is not None and page.status_code == 404:  # it's gone: say so, not "not found"
            page = None
        raise ActionFailed(words, page=page) from None
    except MANAGE_FAILURES as exc:
        print(f"checker web: changing a rule failed: {type(exc).__name__}", file=sys.stderr)
        raise ActionFailed(CANT_CHANGE_SETTINGS) from None
    return say_done(request, "threat-rule")


def _settings_page(
    request, typed=None, version=None, problems=(), status: int = 200
) -> HttpResponse:
    found = setting_forms.page(home(), typed, version)
    order = [field["key"] for section in found["sections"] for field in section["fields"]]
    context = {
        **found,
        **_form_problems(problems, [*order, "confirm_password", "confirm_code"]),
        "saved": request.method == "GET" and request.GET.get("saved") == "1",
        "code_needed": two_factor.code_needed(request),
    }
    return render(request, "manage_settings.html.j2", context, status=status)


@login_required
@require_GET
def manage_settings(request) -> HttpResponse:
    try:
        return _settings_page(request)
    except Exception as exc:  # noqa: BLE001 - whatever it is, a plain page and not a stack trace
        print(f"checker web: can't read the settings: {type(exc).__name__}", file=sys.stderr)
        return _unavailable(request, "The settings file can't be read.")


@action("changed settings", consequential=True)
def settings_save(request) -> HttpResponse:
    """Password again: these decide what's collected, what's kept, and what leaves."""
    try:
        changed = setting_forms.save(home(), request.POST)
    except setting_forms.ChangedMeanwhile as exc:
        words = str(exc)  # the settings as they are now: saving again can't undo someone else's
        raise ActionFailed(
            words, page=_settings_page(request, problems=words, status=400)
        ) from None
    except setting_forms.FormProblem as exc:
        words = visible(str(exc), 800)
        version = request.POST.get("version", "")
        page = _settings_page(
            request, typed=request.POST, version=version, problems=exc.problems, status=400
        )
        raise ActionFailed(words, page=page) from None
    except MANAGE_FAILURES as exc:
        print(f"checker web: changing settings failed: {type(exc).__name__}", file=sys.stderr)
        raise ActionFailed(CANT_CHANGE_SETTINGS) from None
    request.action_detail = setting_forms.changes_in_words(changed)
    return HttpResponseRedirect(f"{reverse('manage_settings')}?saved=1")


def _schedule_page(request, problems=(), status: int = 200, form: str = "") -> HttpResponse:
    """`form`: "stop_" when `problems` are about the form that stops the daily check."""
    hosts = load_inventory().hosts
    time = schedule.timer_time(home())
    running = schedule.timer_running()
    # Its files can be gone while it's still loaded: that one's still there to stop.
    installed = schedule.placement_exists(home()) or running is True
    # The timer's own environment, once there is one: it decides what a run can reach.
    environ = schedule.timer_environment_now(home()) if installed else None
    another_home = installed and schedule.timer_of_another_home(home())
    placed = _placed(problems, form, not another_home and (installed or form != "stop_"))
    context = {
        "installed": installed,
        "another_home": another_home,
        "time_known": time is not None,
        "at": time or "03:00",
        "on_a_mac": sys.platform == "darwin",
        "running": running if installed else None,
        "lingering": schedule.lingering(getpass.getuser()) if installed else None,
        "uses_agent": any(host.auth == "agent" for host in hosts),
        "stops": [
            (host.name, " ".join(found))
            for host in hosts
            if (found := manage.check_blockers(host, unattended=True, environ=environ))
        ],
        **_form_problems(placed[0]),
        "problems_for": placed[1],
        "code_needed": two_factor.code_needed(request),
    }
    if problems and request.POST.get("at"):  # what a refused form held, to show again
        context["at"] = escape(request.POST["at"][:5])
    return render(request, "manage_schedule.html.j2", context, status=status)


@login_required
@require_GET
def manage_schedule(request) -> HttpResponse:
    try:
        return _schedule_page(request)
    except Exception as exc:  # noqa: BLE001 - whatever it is, a plain page and not a stack trace
        return _unreadable_inventory(request, exc)


ANOTHER_HOME = (
    "That timer runs another copy of this tool, so it can't be changed from here. Whoever looks"
    " after this machine can use `checker schedule` there."
)
NO_SESSION = (
    "This web server can't reach this machine's timers: its account's own systemd isn't running."
    " Turn lingering on for the account (`sudo loginctl enable-linger ACCOUNT`), or start the web"
    " server from a logged-in session, or use `checker schedule install` from one."
)


def _timer_failed(request, words, field: str = "") -> ActionFailed:
    """This machine's own command's words, on one line, for whoever looks after it."""
    text = " ".join(str(words).split())
    # "scope bus": newer systemd says "Failed to connect to user scope bus via local transport".
    if any(sign in text for sign in ("connect to bus", "scope bus", "D-Bus", "XDG_RUNTIME_DIR")):
        text = f"{NO_SESSION} ({text})"
    said = visible(text, 800)
    try:
        return ActionFailed(said, page=_schedule_page(request, (Problem(said, field),), 400))
    except Exception:  # noqa: BLE001 - the words are what matter
        return ActionFailed(said)


@action("set the daily check", consequential=True)
def schedule_save(request) -> HttpResponse:
    """Password again: from then on this machine connects to every server and deletes what's past
    its retention period, every day, with nobody there."""
    try:
        at = schedule.parse_time(request.POST.get("at", ""))
    except ValueError:
        raise _timer_failed(request, "Type a time of day, such as 03:00.", "at") from None
    try:
        load_config(home())  # a timer on settings that can't be read would fail every day
        hosts = load_inventory().hosts
        schedule.install(home(), at, hosts, only_this_home=True)
    except schedule.AnotherHome:
        raise _timer_failed(request, ANOTHER_HOME) from None
    except schedule.InstallFailed as exc:
        raise _timer_failed(request, f"The daily check couldn't be set up: {exc}") from None
    except MANAGE_FAILURES as exc:
        print(f"checker web: setting the timer failed: {type(exc).__name__}", file=sys.stderr)
        raise ActionFailed(
            "That couldn't be done: the settings or the servers can't be read."
        ) from None
    request.action_detail = f"every day at {at[0]:02}:{at[1]:02}"
    return say_done(request, "schedule-set")


@action("stopped the daily check", consequential=True)
def schedule_stop(request) -> HttpResponse:
    """Password again: nobody would be told that checks had stopped."""
    try:
        _, stopped = schedule.remove_timer(home(), only_this_home=True)
    except schedule.AnotherHome:
        raise _timer_failed(request, ANOTHER_HOME) from None
    except schedule.InstallFailed as exc:
        raise _timer_failed(request, f"The daily check wasn't stopped: {exc}") from None
    except OSError as exc:
        print(f"checker web: removing the timer failed: {type(exc).__name__}", file=sys.stderr)
        raise ActionFailed(
            "That couldn't be done: this machine's files can't be changed."
        ) from None
    request.action_detail = "stopped" if stopped else "there was none"
    return say_done(request, "schedule-stopped" if stopped else "schedule-none")


def _purge_page(request, done=None, problems=(), status: int = 200) -> HttpResponse:
    found = purging.page(home(), request.GET if request.method == "GET" else request.POST)
    # The choice of what to show is its own form, above: its problem is listed there, unless a
    # refused purge has already said the same.
    problems = as_problems(problems)
    said_already = {problem.words for problem in problems}
    cant = ()
    if found["cant"] and found["cant"] not in said_already:
        cant = (Problem(found["cant"], found["cant_field"]),)
    preview = found["preview"]
    confirming = bool(preview) and not preview["nothing"] and not preview["outside"]
    # Without the form to confirm, its boxes aren't there to link to; the choice's still are.
    fields = ("host", "before") + (
        ("word", "confirm_password", "confirm_code") if confirming else ()
    )
    same = confirming and request.POST.get("sight") == preview["sight"]
    word_kept = same and problems and not any(problem.field == "word" for problem in problems)
    context = {
        **found,
        "done": done,
        "typed_word": escape(_shown(request.POST.get("word", ""))) if word_kept else "",
        **_form_problems(problems, fields),
        "cant_problems": cant,
        "code_needed": two_factor.code_needed(request),
    }
    context["errors"] = beside_fields([*cant, *context["problems"]])
    # Only one list takes focus as the page opens: the refused purge's, when there's one.
    context["cant_focus"] = not context["problems"]
    return render(request, "manage_purge.html.j2", context, status=status)


@login_required
@require_GET
def manage_purge(request) -> HttpResponse:
    """Works out what would go, and changes nothing."""
    try:
        return _purge_page(request)
    except Exception as exc:  # noqa: BLE001 - whatever it is, a plain page and not a stack trace
        print(f"checker web: can't work out a purge: {type(exc).__name__}", file=sys.stderr)
        return _unavailable(request, "The settings or the evidence store can't be read.")


def _purge_target(request, **kwargs) -> str:
    return purging.named(request.POST)


@action("deleted stored evidence", consequential=True, target=_purge_target)
def purge_confirm(request) -> HttpResponse:
    """Password again and the word typed: this can't be undone."""
    try:
        done = purging.run(home(), request.POST)
    except purging.PurgeProblem as exc:
        words = str(exc)
        try:
            page = _purge_page(request, problems=(Problem(words, exc.field),), status=400)
        except Exception:  # noqa: BLE001 - the words are what matter
            page = None
        raise ActionFailed(words, page=page) from None
    request.action_detail = done["summary"]
    try:
        return _purge_page(request, done=done)
    except Exception as exc:  # noqa: BLE001 - it did happen: a plain page, and the record says so
        print(f"checker web: can't show the purge: {type(exc).__name__}", file=sys.stderr)
        return _unavailable(request, "The evidence was deleted, but this page can't be shown.")


def _updates_page(
    request,
    problems=(),
    said: str = "",
    said_style: str = "nudge",
    starting=False,
    status: int = 200,
) -> HttpResponse:
    """`said_style` is the notice `said` is shown as: information, unless the caller says."""
    found = updates.status(home())
    state = (found.get("progress") or {}).get("state")
    offered = bool(found.get("newest")) and found.get("by_installer") and not found.get("requested")
    present = bool(offered) and (not state or state in ("failed", "handed over", "taken back"))
    context = {
        **found,
        "problem_found": found.pop("problem", None),
        **_form_problems(_placed(problems, "", present)[0]),
        "said": said,
        "said_style": said_style,
        "starting": starting,
        "progress_words": updates.words_for(found["progress"]),
        "code_needed": two_factor.code_needed(request),
    }
    return render(request, "manage_updates.html.j2", context, status=status)


@login_required
@require_GET
def manage_updates(request) -> HttpResponse:
    """From this machine's files alone: asking GitHub is its own action, and installing another."""
    try:
        return _updates_page(request)
    except Exception as exc:  # noqa: BLE001 - whatever it is, a plain page and not a stack trace
        print(f"checker web: can't show the updates: {type(exc).__name__}", file=sys.stderr)
        return _unavailable(request, "The settings can't be read.")


def _not_just_checked(request) -> None:
    checked = updates.status(home()).get("checked")
    if checked is not None and (timezone.now() - checked) < timedelta(seconds=60):
        raise ActionFailed("It was checked less than a minute ago. The page shows what was found.")


@action("asked whether a newer version exists", check=_not_just_checked)
def update_check(request) -> HttpResponse:
    """A POST, since it makes this machine contact GitHub, and at most once a minute from these
    pages. No password: it fetches a public list and a signed description, and a stolen session
    gets nothing from it."""
    try:
        found = updates.check_now(home())
    except updates.UpdateError as exc:
        words = str(exc)
        raise ActionFailed(f"{words[:1].upper()}{words[1:]}.") from None
    except Exception as exc:  # noqa: BLE001 - whatever it is, a plain page and not a stack trace
        print(f"checker web: the check for updates failed: {type(exc).__name__}", file=sys.stderr)
        raise ActionFailed("The check couldn't be made.") from None
    newest = found.get("newest")
    style = "nudge"
    if found.get("problem"):
        request.action_detail = f"couldn't tell: {found['problem']}"
        said = "The check didn't finish. " + found["problem"]
        style = "error"
    elif newest:
        request.action_detail = f"version {newest['version']} is available"
        said = f"Version {newest['version']} is available."
    else:
        request.action_detail = "nothing newer"
        said = "No newer version was found."
    return _updates_page(request, said=said, said_style=style)


def _posted_version(request, **kwargs) -> str:
    return request.POST.get("version", "")[:40]


@action("started an update", consequential=True, target=_posted_version)
def update_start(request) -> HttpResponse:
    """Password again: this replaces the tool's code, through the root service."""
    version = _posted_version(request)
    try:
        updates.releases.version_key(version)
    except updates.releases.ReleaseError:
        raise ActionFailed("That isn't a version.") from None
    found = updates.status(home())
    newest = found.get("newest") or {}
    if newest.get("version") != version:
        raise ActionFailed(
            "That isn't the newest version this machine knows of. Check again, then try again."
        )
    if not found.get("by_installer"):
        raise ActionFailed("This machine wasn't set up by the installer, so updates are by hand.")
    if not updates.prepare_in_background(home(), version):
        raise ActionFailed("A check or an update is already under way. Reload the page.")
    return _updates_page(
        request,
        said=f"Getting version {version}. Reload this page to follow it.",
        said_style="nudge started",
        starting=True,
    )


@action("took back an update request")
def update_cancel(request) -> HttpResponse:
    if not updates.cancel(home()):
        raise ActionFailed("There was no request waiting.")
    return _updates_page(
        request,
        said="The request is taken back. Nothing was installed.",
        said_style="nudge success",
    )


def _first_setup_page(
    request, problems=(), status: int = 200, form: str = "", typed: bool = False
) -> HttpResponse:
    """`form`: "key_" when `problems` are about the form that makes this machine's key. `typed`:
    show what the refused choices held, with the version they started from, so saving them again
    is refused if the settings changed meanwhile."""
    if typed:
        found = first_setup.progress(home(), request.POST, request.POST.get("version", ""))
    else:
        found = first_setup.progress(home())
    order = [field["key"] for field in found["choices"]["fields"]]
    present = not found["done"]["key" if form == "key_" else "choices"]
    problems, form = _placed(problems, form, present)
    context = {
        **found,
        # The choices' problems follow the choices' order. The key form has only its confirmation.
        **_form_problems(problems, None if form else [*order, "confirm_password", "confirm_code"]),
        "problems_for": form,
        "code_needed": two_factor.code_needed(request),
    }
    return render(request, "first_setup.html.j2", context, status=status)


def _setup_refused(request, words, problems=(), typed: bool = False) -> ActionFailed:
    try:
        page = _first_setup_page(request, problems or words, 400, typed=typed)
        return ActionFailed(words, page=page)
    except Exception:  # noqa: BLE001 - the words are what matter
        return ActionFailed(words)


@login_required
@require_GET
def first_setup_page(request) -> HttpResponse:
    """Worked out from what's really there each time, so it can't drift from it."""
    try:
        return _first_setup_page(request)
    except Exception as exc:  # noqa: BLE001 - whatever it is, a plain page and not a stack trace
        print(f"checker web: can't read the setup: {type(exc).__name__}", file=sys.stderr)
        return _unavailable(request, "The settings or the evidence store can't be read.")


def _evidence_key_named(request, **kwargs) -> str:
    """The key's public half, for the record. If the settings can't be read, the record says that
    instead, and the action itself says why in words."""
    try:
        return first_setup.this_key(home())
    except Exception:  # noqa: BLE001 - a name for the record, whatever stops the settings
        return "(the settings can't be read)"


@action(first_setup.KEY_SAVED, target=_evidence_key_named)
def first_setup_key_saved(request) -> HttpResponse:
    """No password: it changes nothing but the reminder, and says who said so. Back to whichever
    page it was said on."""
    return say_done(request, "key-saved-here" if request.POST.get("back") == "key" else "key-saved")


def _key_page(request, shown: str = "", problems=(), status: int = 200) -> HttpResponse:
    facts = first_setup.key_facts(home())
    present = bool(facts["evidence_key"]) and not facts["evidence_key_lost"] and not shown
    context = {
        **facts,
        "shown": shown,
        **_form_problems(_placed(problems, "", present)[0]),
        "code_needed": two_factor.code_needed(request),
    }
    return render(request, "manage_evidence_key.html.j2", context, status=status)


@login_required
@require_GET
def manage_evidence_key(request) -> HttpResponse:
    """What the key is for and what losing it, or this machine, means. Never the key itself: that
    takes the confirmation below."""
    try:
        return _key_page(request)
    except Exception as exc:  # noqa: BLE001 - whatever it is, a plain page and not a stack trace
        print(f"checker web: can't read the key's settings: {type(exc).__name__}", file=sys.stderr)
        return _unavailable(request, "The settings can't be read.")


@action(
    first_setup.SHOWED_KEY,
    consequential=True,
    target=_evidence_key_named,
)
def evidence_key_show(request) -> HttpResponse:
    """Password again, and a code: this is the key to all the evidence. It's shown in the page, to
    paste into a password manager, and never offered as a file."""
    try:
        line = first_setup.evidence_key_line(home())
    except Exception as exc:  # noqa: BLE001 - whatever stops it, the page says so in the tool's words
        print(f"checker web: the evidence key can't be read: {type(exc).__name__}", file=sys.stderr)
        words = (
            "The evidence key can't be read from this machine. Its file may be missing or damaged,"
            " or the settings may not name it: whoever looks after this machine should look."
        )
        try:
            page = _key_page(request, problems=words, status=400)
        except Exception:  # noqa: BLE001 - the words are what matter
            page = None
        raise ActionFailed(words, page=page) from None
    return _key_page(request, shown=line)


@action(first_setup.CHOSE, consequential=True)
def first_setup_choices(request) -> HttpResponse:
    """Password again, as on the settings page: it's the same settings, by the same code."""
    try:
        changed = setting_forms.save(home(), request.POST)
    except setting_forms.ChangedMeanwhile as exc:
        raise _setup_refused(request, str(exc)) from None
    except setting_forms.FormProblem as exc:
        raise _setup_refused(request, visible(str(exc), 800), exc.problems, typed=True) from None
    except MANAGE_FAILURES as exc:
        print(f"checker web: first setup's choices failed: {type(exc).__name__}", file=sys.stderr)
        raise ActionFailed(CANT_CHANGE_SETTINGS) from None
    request.action_detail = setting_forms.changes_in_words(changed)
    return say_done(request, "choices")


@action("made this machine's SSH key", consequential=True)
def first_setup_make_key(request) -> HttpResponse:
    """Password again: it's a credential for every server that comes to accept it."""
    try:
        request.action_detail = first_setup.make_key(home())
    except first_setup.KeyExists as exc:
        raise ActionFailed(str(exc)) from None
    except OSError as exc:
        print(f"checker web: making the key failed: {type(exc).__name__}", file=sys.stderr)
        raise ActionFailed(
            "That couldn't be done: this machine's files can't be written."
        ) from None
    return say_done(request, "machine-key")


@login_required
@require_GET
def manage_prepare(request) -> HttpResponse:
    """The commands to paste on a server, filled in. Works out text, and contacts nothing."""
    name = request.GET.get("host", "")
    try:
        if not _known_host(name):
            return not_found(request)
        host = load_inventory().get(name)
        context = first_setup.commands_for(home(), host, request.GET.get("from", ""))
    except Exception as exc:  # noqa: BLE001 - whatever it is, a plain page and not a stack trace
        return _unreadable_inventory(request, exc)
    local_pc = machine_status.install_route() == "local"
    found = context["from_problem"]
    context.update(_form_problems((Problem(found, "from"),) if found else ()))
    return render(
        request, "manage_prepare.html.j2", {"host": host, "local_pc": local_pc, **context}
    )


@for_viewers
@login_required
@require_GET
def checks_page(request) -> HttpResponse:
    rows = list(CheckRun.objects.order_by("-id")[: runs.KEEP])
    return render(
        request,
        "checks.html.j2",
        {
            "rows": [_run_row(run) for run in rows],
            # Here as well, on a page that doesn't update itself, so the choice can be made
            # without a reload in the middle of it (review).
            "update_every": _update_every(request.user),
            "update_choices": UPDATE_CHOICES,
        },
    )


def _run_row(run) -> dict:
    return {
        "id": run.id,
        "kind": {"analysis": "Analysis", "advice": "AI advice"}.get(run.kind, "Check"),
        "hosts": ", ".join(json.loads(run.hosts)),
        "who": run.who,
        "started": run.started_at,
        "state": runs.state_of(run),
        "running": runs.is_running(run.id),
    }


@login_required
@require_GET
def check_new(request) -> HttpResponse:
    names = request.GET.getlist("host")
    try:
        ready, asking, blocked = _check_plan(request, names)
    except Exception as exc:  # noqa: BLE001 - whatever it is, a plain page and not a stack trace
        return _unreadable_inventory(request, exc)
    return render(
        request,
        "check_new.html.j2",
        {
            "ready": ready,
            "asking": asking,
            "blocked": blocked,
            "unknown": bool(names) and not (ready or asking or blocked),
        },
    )


def _names_of(request, **kwargs) -> str:
    return ", ".join(request.POST.getlist("host")) or "every server"


def _not_too_many_starts(request) -> None:
    if accounts.too_many_starts(request.user.get_username()):
        raise ActionFailed(
            f"You've started {accounts.MAX_STARTS} checks, analyses and requests for AI advice in"
            " the last hour, which is as many as one person can. Try again later. If you didn't"
            " start them, change your password: the Activity page shows what ran."
        )


@action(accounts.STARTS[0], target=_names_of, check=_not_too_many_starts)
def check_start(request) -> HttpResponse:
    try:
        ready, asking, _ = _check_plan(request, request.POST.getlist("host"))
    except Exception as exc:  # noqa: BLE001 - whatever it is, a plain page and not a stack trace
        print(f"checker web: can't read the servers: {type(exc).__name__}", file=sys.stderr)
        raise ActionFailed("The list of servers can't be read.") from None
    passwords = {host.name: request.POST.get(f"password-{host.name}", "") for host in asking}
    missing = [name for name, password in passwords.items() if not password]
    if missing:
        raise ActionFailed(f"Type the password for {', '.join(missing)} and try again.")
    hosts = [host.name for host in [*ready, *asking]]
    if not hosts:
        raise ActionFailed("None of those servers can be checked from here yet.")
    return _start_run(request, "check", hosts, passwords)


def _start_run(request, kind: str, hosts: list[str], passwords=None) -> HttpResponse:
    try:
        run_id = runs.start(
            kind,
            hosts,
            request.user.get_username(),
            accounts.client_address(request),
            passwords,
        )
    except runs.Held:
        raise ActionFailed("Stored evidence is being deleted. Try again in a moment.") from None
    except runs.AlreadyRunning as exc:  # a double-click's other half, or someone else's
        where = reverse("check", kwargs={"run_id": exc.run_id}) + "?busy=1"
        raise ActionFailed(
            "another check was already running", page=HttpResponseRedirect(where)
        ) from None
    except OSError as exc:
        print(f"checker web: a check didn't start: {type(exc).__name__}", file=sys.stderr)
        raise ActionFailed("The check couldn't be started.") from None
    return HttpResponseRedirect(reverse("check", kwargs={"run_id": run_id}))


@action(
    accounts.STARTS[1],
    target=lambda request, **kwargs: request.POST.get("host", ""),
    check=_not_too_many_starts,
)
def analyze_start(request) -> HttpResponse:
    """Runs the checks again on what was last collected, connecting to nothing: after a new threat
    pack or a changed rule, say."""
    name = request.POST.get("host", "")
    try:
        known = any(host.name == name for host in _inventory_hosts(request, [name]))
    except Exception as exc:  # noqa: BLE001 - whatever it is, a plain page and not a stack trace
        print(f"checker web: can't read the servers: {type(exc).__name__}", file=sys.stderr)
        raise ActionFailed("The list of servers can't be read.") from None
    if not name or not known:
        raise ActionFailed("That server isn't in the list of servers.")
    return _start_run(request, "analysis", [name])


@for_viewers
@login_required
@require_GET
def check_page(request, run_id: int) -> HttpResponse:
    if run_id >= 2**63:
        return not_found(request)
    run = CheckRun.objects.filter(pk=run_id).first()
    if run is None:
        return not_found(request)
    # The state first, then the output: a run ending in between then shows its last lines.
    now_seen = runs.snapshot(run)
    lines = runs.output_lines(run.id)
    checking = run.kind == "check" and not now_seen["running"]
    row = {**_run_row(run), "state": now_seen["state"], "running": now_seen["running"]}
    now = timezone.now()
    end = now_seen["end"]
    return render(
        request,
        "check.html.j2",
        {
            "run": row,
            "lines": lines,
            "so_far": {
                **runs.progress_of(runs.progress_lines(run.id), json.loads(run.hosts)),
                "took": wording.elapsed((end - run.started_at).total_seconds()) if end else "",
            },
            "update_every": (every := _update_every(request.user)),
            "update_words": dict(UPDATE_CHOICES)[every].lower()
            if every
            else "when you press Refresh",
            "update_choices": UPDATE_CHOICES,
            "updated": now.astimezone(UTC).strftime("%H:%M:%S UTC"),
            "stamp": int(now.timestamp()),
            # Kept by each update, so someone whose check didn't start still reads why.
            "keep": "&busy=1" if "busy" in request.GET else "",
            "try_these": first_setup.what_to_try(lines) if checking else [],
            "check_hosts": json.loads(run.hosts),
            "busy": "busy" in request.GET,
            # Not on an update of a page already open, nor when someone opens it later from Checks.
            "just_started": "at" not in request.GET and now - run.started_at < timedelta(minutes=1),
            "stopping": now_seen["stopping"],
            "from_decide": run.kind == "advice",
        },
    )


def _update_every(user) -> int:
    """How often this person's running-check pages update themselves (U.7): 30 seconds unless
    they chose otherwise."""
    chosen = Preferences.objects.filter(user=user).values_list("update_every", flat=True).first()
    return chosen if chosen in UPDATE_EVERY else 30


@for_viewers
@login_required
@require_POST
def check_updates(request) -> HttpResponse:
    """Someone's choice of how often a running check's page updates, kept with their account so
    it follows them to any browser (decision 4). Anyone signed in may choose their own."""
    try:
        every = int(request.POST.get("every", ""))
    except ValueError:
        every = -1
    if every in UPDATE_EVERY:
        Preferences.objects.update_or_create(user=request.user, defaults={"update_every": every})
    return HttpResponseRedirect(_safe_back(request))


@action("stopped a check", target=lambda request, run_id, **kwargs: str(run_id))
def check_stop(request, run_id: int) -> HttpResponse:
    if run_id >= 2**63 or not runs.stop(run_id):
        raise ActionFailed("That check isn't running any more.")
    return HttpResponseRedirect(reverse("check", kwargs={"run_id": run_id}))


def _posted_rule(request, **kwargs) -> str:
    what = request.POST.get("rule") or request.POST.get("file", "")
    return f"{request.POST.get('host', '')}: {what}"


@login_required
@require_GET
def decide_page(request) -> HttpResponse:
    """Everything shown here is what a decision would do, worked out without changing anything."""
    name = request.GET.get("host", "")
    try:
        if not _known_host(name):
            return not_found(request)
    except Exception as exc:  # noqa: BLE001 - whatever it is, a plain page and not a stack trace
        return _unreadable_inventory(request, exc)
    page = _decide_page(request, name)
    if page.status_code == 200:
        record_if_possible(request, "viewed what could be decided about a server", name)
    return page


def _decide_page(request, name: str, problems=(), form: str = "", status: int = 200):
    """`form`: whose boxes `problems` are about, since each rule has its own forms. If what that
    form decides changed since the page it was sent from, it isn't offered again: deciding the
    new version takes opening the page again and looking at it (John, 2026-12-12)."""
    try:
        found = read_host(home(), name)
        choice = decide.baseline_choice(home(), name)
        owner = request.user.get_username()
        rules, more_rules = decide.previews(home(), name, owner)
        enabled = found[3] if found else False
    except EvidenceError as exc:
        return _unavailable(request, str(exc))
    except Exception as exc:  # noqa: BLE001 - whatever it is, a plain page and not a stack trace
        print(f"checker web: can't read the results: {type(exc).__name__}", file=sys.stderr)
        return _unavailable(request, "A settings file or the evidence key can't be read.")
    shown = {"ask_"} if enabled else set()
    if choice and choice.current and choice.current != choice.bundle and not choice.problem:
        shown.add("accept_")
    prefixes = [_approve_prefix(rule.file, rule.digest) for rule in rules]
    shown |= {prefix for prefix, rule in zip(prefixes, rules, strict=True) if not rule.problem}
    withheld = _withheld(request, form, shown, choice, rules, prefixes)
    # Said once: a refusal from the store may already say it changed, in its own words.
    store_said = any(
        not problem.field and "changed" in str(problem.words) for problem in as_problems(problems)
    )
    problems, form = _placed(problems, form, form in shown and form not in withheld)
    if withheld and not store_said:
        words = (
            "What this decides changed since this page opened. Look at what it would do now, then"
            " open the page again to decide."
        )
        problems = (Problem(words), *problems)
    return render(
        request,
        "decide.html.j2",
        {
            "problems": problems,
            "errors": beside_fields(problems),
            "problems_for": form,
            # What a refused form held, to show again, unchanged by the pages' filter.
            "typed_reason": (
                escape(_shown(request.POST.get("reason", ""))) if problems and not withheld else ""
            ),
            "name": name,
            "row": wording.row(found[0]) if found else None,
            "choice": choice,
            "rules": rules,
            "rule_forms": prefixes,
            "withheld": withheld,
            "more_rules": more_rules,
            "advisor_on": enabled,
            "code_needed": two_factor.code_needed(request),
            "worried": bool(found) and found[0].band in decide.TOO_WORRYING,
        },
        status=status,
    )


def _withheld(request, form: str, shown, choice, rules, prefixes) -> set[str]:
    """The decision forms not to offer again: the one that was sent, if what it decides changed.
    A rule's form is named for its place and content in its file, so when another rule there is
    decided, the file is edited or the rule moves to another file, the name it was sent under has
    gone, and the rule under a new name is the same decision, changed: then every rule from that
    file, and any with that rule's name, is held back."""
    if form == "accept_" or form in prefixes:  # still where and as it was
        changed = form in shown and _decision_changed(request, form, choice, rules, prefixes)
        return {form} if changed else set()
    if not form.startswith("approve_"):
        return set()
    file, name = request.POST.get("file", ""), request.POST.get("rule", "")
    return {
        prefix
        for prefix, rule in zip(prefixes, rules, strict=True)
        if rule.file == file or rule.id == name
    }


def _decision_changed(request, form: str, choice, rules, prefixes) -> bool:
    """Whether the form that was sent showed something other than what it would decide now."""
    post = request.POST
    if form == "accept_":
        return (post.get("bundle"), post.get("sight")) != (choice.bundle, choice.sight)
    for prefix, rule in zip(prefixes, rules, strict=True):
        if prefix == form:
            return post.get("sight") != rule.sight
    return False


def _approve_prefix(file: str, digest: str) -> str:
    """The same rule can be proposed in two files, so both name the form."""
    return "approve_" + hashlib.sha256(f"{file}\0{digest}".encode()).hexdigest()[:16] + "_"


def _approve_form(request) -> str:
    _, file, digest = _rule_from_form(request)
    return _approve_prefix(file, digest)


def _rule_from_form(request) -> tuple[str, str, str]:
    post = request.POST
    return post.get("host", ""), post.get("file", ""), post.get("digest", "")


CANT_DECIDE = "That couldn't be done: a file or the evidence store can't be read or written."


def _deciding(request, work, code: str, form: str = "") -> HttpResponse:
    """`code` is what its page says once it's done (notices.DONE). Whatever stands in its way, in
    words, and the record says it failed. With `form`, the prefix of the form that was sent, the
    words are listed above it on the page again."""
    name = request.POST.get("host", "")
    try:
        if not _known_host(name):
            raise ActionFailed("That server isn't in the list of servers.")
        work(name)
    except ActionFailed:
        raise
    except (ValueError, EvidenceError) as exc:
        words = visible(str(exc), 800)
        page = None
        if form:
            try:
                page = _decide_page(request, name, words, form, status=400)
            except Exception:  # noqa: BLE001 - the words are what matter
                page = None
            if page is not None and page.status_code != 400:  # it couldn't be shown: the words
                page = None
        raise ActionFailed(words, page=page) from None
    except (OSError, *DATABASE_ERRORS, yaml.YAMLError, WhitelistError) as exc:
        print(f"checker web: a decision failed: {type(exc).__name__}", file=sys.stderr)
        raise ActionFailed(CANT_DECIDE) from None
    return say_done(request, code, host=name)


def _reason_given(request) -> None:
    """Before the confirmation, so a code isn't used up on a form that can't work."""
    if request.POST.get("reason", "").strip():
        return
    words = "Say why these changes are expected, so the record explains it."
    name = request.POST.get("host", "")
    page = None
    try:
        if _known_host(name):
            page = _decide_page(request, name, (Problem(words, "reason"),), "accept_", 400)
    except Exception:  # noqa: BLE001 - the words are what matter
        page = None
    raise ActionFailed(words, page=page if page is not None and page.status_code == 400 else None)


@action(
    "accepted a baseline",
    consequential=True,
    target=_posted_host,
    check=_reason_given,
)
def baseline_accept(request) -> HttpResponse:
    return _deciding(
        request,
        lambda name: decide.accept_baseline(
            home(),
            name,
            request.POST.get("bundle", ""),
            request.POST.get("sight", ""),
            request.POST.get("reason", ""),
            request.user.get_username(),
        ),
        "baseline",
        "accept_",
    )


@action(
    "approved a whitelist rule",
    consequential=True,
    target=_posted_rule,
)
def rule_approve(request) -> HttpResponse:
    _, file, digest = _rule_from_form(request)
    sight = request.POST.get("sight", "")
    who = request.user.get_username()
    return _deciding(
        request,
        lambda name: decide.approve(home(), name, file, digest, sight, who),
        "rule-approved",
        _approve_form(request),
    )


@action("refused a whitelist rule", target=_posted_rule)
def rule_refuse(request) -> HttpResponse:
    _, file, digest = _rule_from_form(request)
    return _deciding(
        request, lambda name: decide.refuse(home(), name, file, digest), "rule-refused"
    )


@action("discarded a proposal file", target=_posted_rule)
def rule_discard(request) -> HttpResponse:
    _, file, _ = _rule_from_form(request)
    return _deciding(request, lambda name: decide.discard(home(), name, file), "file-discarded")


@action(
    accounts.STARTS[2],
    consequential=True,
    target=_posted_host,
    check=_not_too_many_starts,
)
def rules_ask(request) -> HttpResponse:
    """The password, since this spends the organization's money."""
    name = _posted_host(request)
    try:
        known = _known_host(name)
    except Exception as exc:  # noqa: BLE001 - whatever it is, a plain page and not a stack trace
        print(f"checker web: can't read the servers: {type(exc).__name__}", file=sys.stderr)
        raise ActionFailed("The list of servers can't be read.") from None
    if not known:
        raise ActionFailed("That server isn't in the list of servers.")
    return _start_run(request, "advice", [name])


ACTIVITY_PAGE = 200


@for_viewers
@login_required
@require_GET
def activity_page(request) -> HttpResponse:
    rows = ActionRecord.objects.order_by("-id")
    try:
        before = int(request.GET.get("before", ""))
    except ValueError:
        before = 0
    if 0 < before < 2**63:  # by id, so new lines arriving don't shift the pages
        rows = rows.filter(id__lt=before)
    rows = list(rows[: ACTIVITY_PAGE + 1])
    return render(
        request,
        "activity.html.j2",
        {
            "rows": rows[:ACTIVITY_PAGE],
            "older": rows[ACTIVITY_PAGE - 1].id if len(rows) > ACTIVITY_PAGE else None,
        },
    )


def _unavailable(request, detail: str) -> HttpResponse:
    return render(
        request,
        "problem.html.j2",
        {"title": "The results can't be read right now", "detail": detail},
        status=503,
    )


def _error(request, title: str, status: int) -> HttpResponse:
    return render(request, "problem.html.j2", {"title": title}, status=status)


def bad_request(request, exception=None) -> HttpResponse:
    return _error(request, "That request wasn't understood", 400)


def forbidden(request, exception=None) -> HttpResponse:
    return _error(request, "That isn't allowed", 403)


def csrf_failed(request, reason="") -> HttpResponse:
    return _error(request, "That form has expired: go back, reload it and try again", 403)


def not_found(request, exception=None) -> HttpResponse:
    return _error(request, "There's nothing here", 404)


def server_error(request) -> HttpResponse:
    return _error(request, "Something went wrong in the tool", 500)
