"""The one way a page changes anything, and the record of it (plan 5.10).

Viewing pages read. Anything else goes through `action`: signed in, POST, CSRF-checked by the
middleware, and recorded from start to finish. If it can't be recorded as started, it doesn't
happen. A consequential action, one that changes what later findings mean or removes data, also
needs the password, and a code if two-factor is on, given in the last three minutes (`confirmed`;
signing in counts): someone with a stolen session or at a browser left open has to know them.
Forms don't carry the boxes: a consequential action asked for outside those minutes gets a page
of its own asking for them, which sends the same form on once they're given (John, 2026-12-19:
asked once, and the boxes only when they're needed). A password manager is asked to fill the
password in only when a code is asked for too: then the phone is what a browser left open lacks.
(Getting signed threat updates is the exception: whoever holds a session can't choose what comes
in, from where, or which version, and nothing goes out.) Actions call what the command line
calls; no logic of their own lives here. They should keep their transactions short, since every
page that records something waits for them."""

from __future__ import annotations

import sys
from functools import wraps

from django.contrib.auth import logout
from django.contrib.auth.decorators import login_required
from django.db import connection, transaction
from django.shortcuts import render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST
from markupsafe import escape

from checker.report import visible
from checker.web import accounts, alerts, confirmed, two_factor
from checker.web.models import ActionRecord
from checker.web.problems import Problem, beside_fields

GATED = set()  # every view `action` made: no attribute a view could set by hand gets in here


class ActionFailed(Exception):
    """An action's way to say it didn't work, in the tool's own words, for the page and the
    record. Returning normally is what the record calls "done". `page` shows something better than
    the words alone, and `sign_out` ends the session once the record has said who it was."""

    def __init__(self, words: str, page=None, sign_out: bool = False):
        super().__init__(words)
        self.words, self.page, self.sign_out = words, page, sign_out


def record(request, action: str, target: str = "", outcome: str = "done", detail: str = "") -> None:
    """One line in the permanent record. The tool's own words only, and never evidence."""
    user = getattr(request, "user", None)
    who = user.get_username() if user is not None and user.is_authenticated else ""
    ActionRecord.objects.create(
        at=timezone.now(),
        who=who[:150],
        address=accounts.client_address(request)[:64],
        action=action[:64],
        target=str(visible(target, 200)),
        outcome=outcome[:32],
        detail=str(visible(detail, 1000)),
    )


def record_if_possible(
    request, action: str, target: str = "", outcome: str = "done", detail: str = ""
) -> None:
    """For what must go ahead anyway: reading evidence on a full disk, or signing out."""
    try:
        with transaction.atomic():  # a failure here can't undo a transaction around it
            record(request, action, target, outcome, detail)
    except Exception as exc:  # noqa: BLE001 - whatever it is, the page still has to work
        print(f"checker web: not recorded: {action}: {type(exc).__name__}", file=sys.stderr)


def confirmation_refused(request, action: str, target: str) -> Problem | None:
    """Why a consequential action can't go ahead, for the page; None if it can. Too many wrong
    passwords end the session, so whoever is guessing has to sign in to go on. With two-factor on,
    a wrong password and a wrong code get the same words."""
    if confirmed.minutes_left(request):
        return None
    if "confirm_password" not in request.POST:  # asked for now: nothing typed, nothing to count
        return ASK
    session = request.session.session_key
    if not accounts.begin_confirmation(session):
        return Problem(_signed_out(request, action, target))
    user = request.user
    right_password = user.check_password(request.POST.get("confirm_password", ""))
    code_needed = two_factor.code_needed(request)
    code = request.POST.get("confirm_code", "")
    # The password first: a code isn't used up on someone who doesn't know it.
    if right_password and code_needed and (wait := two_factor.minutes_to_wait(user, code)):
        accounts.forgive_one_confirmation(session)
        return Problem(two_factor.wait_words(wait), "confirm_code")
    if right_password and (not code_needed or two_factor.check_code(user, code)):
        accounts.clear_confirmations(session)
        confirmed.mark(request, with_code=code_needed)
        return None
    if accounts.confirmations_used_up(session):
        return Problem(_signed_out(request, action, target))
    wrong = "wrong code" if right_password else "wrong password"
    record_if_possible(request, action, target, "refused", wrong)
    if code_needed:  # not "nothing was changed": a double-click's other request may have worked
        words = (
            "That password or code didn't work. A code works only once, so if you just used one,"
            " wait for the next. If you clicked twice, the first click may have gone through: the"
            " Activity page shows what ran."
        )
        return Problem(words, "confirm_password")
    return Problem("That password didn't work, so nothing was changed.", "confirm_password")


ASK = Problem("", "confirm_password")  # not refused: asked for the password for the first time

# What the record says was done, as what the person asked to do, for the page asking to confirm it.
_ASKING = {
    "added": "add", "changed": "change", "removed": "remove", "trusted": "trust", "put": "put",
    "set": "set", "stopped": "stop", "deleted": "delete", "started": "start", "made": "make",
    "turned": "turn", "invited": "invite", "accepted": "accept", "approved": "approve",
    "refused": "refuse", "retired": "retire", "showed": "see", "discarded": "discard",
    "asked": "ask", "saved": "save",
}  # fmt: skip


def asked_to(name: str) -> str:
    """ "remove a server" for "removed a server"; empty for a name it can't turn round."""
    verb, _, rest = name.partition(" ")
    if verb not in _ASKING or not rest:
        return ""
    return f"{_ASKING[verb]} {rest.replace('their ', 'your ')}"


def _confirm_page(request, problem: Problem, secret=(), back: str = "", name="", target=""):
    """The form as it was sent, again, with the boxes to confirm it: what the person chose is
    carried in hidden fields, and the page isn't kept by the browser, since those can be anything
    a form takes. A form with a `secret` field, such as a new password, is never carried: the page
    only confirms, then goes `back` to the form, to be filled in again (John, 2026-12-19)."""
    retype = any(request.POST.get(field) for field in secret)
    again = request.path == reverse("confirm_only")  # a wrong password there: still to retype
    if retype:
        posted = [("next", back(request) if callable(back) else reverse(back))]
    else:
        posted = [
            (key, value)
            for key, values in request.POST.lists()
            if key not in ("csrfmiddlewaretoken", "confirm_password", "confirm_code")
            for value in values
        ]
    # Escaped here, whole: the pages' filter would cut or change a long value.
    carried = [(escape(key), escape(value)) for key, value in posted]
    problems = () if problem is ASK else (problem,)
    context = {
        "carried": carried,
        "action_path": reverse("confirm_only") if retype else request.path,
        "retype": retype or again,
        "asked_to": asked_to(name),
        "target": target,
        "code_needed": two_factor.code_needed(request),
        "problems": problems,
        "errors": beside_fields(problems),
        "minutes": int(confirmed.WINDOW.total_seconds() // 60),
    }
    response = render(request, "confirm.html.j2", context, status=403)
    response["Cache-Control"] = "no-store"
    return response


def _signed_out(request, action: str, target: str) -> str:
    record_if_possible(request, action, target, "refused", "too many wrong tries: signed out")
    logout(request)
    # Not "nothing was changed": a double-click's other request may have gone through.
    return "Too many wrong tries, so you've been signed out. The Activity page shows what ran."


def _refused_page(request, words: str, status: int = 403):
    signed_out = not request.user.is_authenticated
    context = {"title": words, "sign_in_again": signed_out}
    return render(request, "problem.html.j2", context, status=status)


def action(
    name: str,
    consequential: bool = False,
    target=lambda request, **kwargs: "",
    check=None,
    secret=(),
    back: str = "",
):
    """Make a view an action. `target` says what it acts on, for the record. `check` raises
    ActionFailed for a form that can't work, before a code is used up confirming it. `secret`
    names fields never carried to the page that asks for the password, and `back` the page their
    form is on, to go back to once it's given: a URL name, or a function of the request that gives
    the path."""
    if secret and not back:
        raise TypeError(f"{name}: a form with secret fields needs a page to go back to")

    def decorate(view):
        if getattr(view, "csrf_exempt", False):
            raise TypeError(f"{name}: an action can't be exempt from the CSRF check")

        @login_required
        @require_POST
        @wraps(view)
        def wrapped(request, *args, **kwargs):
            if connection.in_atomic_block:
                raise RuntimeError(f"{name}: in a transaction, its record would be undone with it")
            try:
                on = str(target(request, **kwargs))
            except Exception as exc:
                record(request, name, "(couldn't be named)", "failed", type(exc).__name__)
                raise
            if check is not None:
                try:
                    check(request)
                except ActionFailed as exc:
                    record_if_possible(request, name, on, "failed", exc.words)
                    return exc.page or _refused_page(request, exc.words, status=400)
                except Exception as exc:
                    record_if_possible(request, name, on, "failed", type(exc).__name__)
                    raise
            if consequential:
                refused = confirmation_refused(request, name, on)
                if refused and not request.user.is_authenticated:  # too many tries: signed out
                    return _refused_page(request, refused.words)
                if refused:
                    return _confirm_page(request, refused, secret, back, name, on)
            record(request, name, on, "started")  # if this fails, nothing has happened
            # Before as well as after: a page the view draws itself, such as what a purge says
            # when it's done, reads the answer afresh, after the change.
            alerts.forget()
            try:
                response = view(request, *args, **kwargs)
            except ActionFailed as exc:
                record_if_possible(request, name, on, "failed", exc.words)
                if exc.sign_out:
                    logout(request)
                if exc.page is not None:
                    return exc.page
                return _refused_page(request, exc.words, status=400)
            except Exception as exc:
                record_if_possible(request, name, on, "failed", type(exc).__name__)
                raise
            finally:
                alerts.forget()  # it may have changed which servers need attention
            done = "done" if response.status_code < 400 else f"failed: {response.status_code}"
            # It has happened: say what it did. A view can add the tool's own words about it.
            record_if_possible(request, name, on, done, getattr(request, "action_detail", ""))
            return response

        GATED.add(wrapped)
        return wrapped

    return decorate
