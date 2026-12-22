"""What a page says after an action sent someone back to it (U.11, second part).

An action that redirects names what it did with one of the codes below, as `?done=CODE`, and only
these words are ever shown: nothing from the address is. A code counts on its own page alone, and
the page's template also holds one back when what the page itself shows says otherwise, since the
address can be kept, reloaded or sent to someone."""

from typing import NamedTuple
from urllib.parse import urlencode

from django.http import HttpResponseRedirect
from django.urls import reverse


class Notice(NamedTuple):
    page: str  # the only view it's shown on
    style: str  # "success", "warning", or "" for information
    said: str
    more: str = ""


DONE = {
    # Servers
    "server-added": Notice(
        "manage_server", "success", "The server is added.", "What to do next is below."
    ),
    "server-added-no-password": Notice(
        "manage_server",
        "warning",
        "The server is added, but its password couldn't be saved.",
        "Type it again under Its password, below.",
    ),
    "server-changed": Notice("manage_server", "success", "The server's settings are saved."),
    "server-unchanged": Notice(
        "manage_server", "", "Nothing changed:", "the settings were already like this."
    ),
    "server-password": Notice("manage_server", "success", "The server's password is saved."),
    "server-confirmed": Notice("manage_server", "success", "The server's identity is confirmed."),
    "server-removed": Notice(
        "manage",
        "success",
        "The server is removed.",
        "It isn't checked any more. The results stored for it stay for now.",
    ),
    # People
    "access-full": Notice("manage_people", "success", "Their access is changed to full access."),
    "access-view": Notice("manage_people", "success", "Their access is changed to view only."),
    "person-removed": Notice(
        "manage_people", "success", "They're removed.", "They can't sign in any more."
    ),
    # Threat updates
    "threat-stopped": Notice(
        "manage_threats",
        "success",
        "The threat update is stopped.",
        "It isn't looked for any more.",
    ),
    "threat-back": Notice("manage_threats", "success", "The threat update is back in use."),
    "threat-rule": Notice(
        "manage_threats", "success", "Which servers the threat updates apply to is saved."
    ),
    # The daily check
    "schedule-set": Notice("manage_schedule", "success", "The daily check is set."),
    "schedule-stopped": Notice(
        "manage_schedule",
        "success",
        "The daily check is stopped.",
        "Servers are only checked when someone asks.",
    ),
    "schedule-none": Notice("manage_schedule", "", "There was no daily check to stop."),
    # First setup, and the evidence key's own page
    "key-saved": Notice("first_setup", "success", "Noted: the evidence key is backed up."),
    "key-saved-here": Notice(
        "manage_evidence_key", "success", "Noted: the evidence key is backed up."
    ),
    "choices": Notice("first_setup", "success", "Your choices are saved."),
    "machine-key": Notice("first_setup", "success", "This machine's key is made."),
    # Deciding what's normal
    "baseline": Notice(
        "decide",
        "success",
        "The baseline is accepted.",
        "It's used the next time results are worked out.",
    ),
    "rule-approved": Notice(
        "decide",
        "success",
        "The rule is approved.",
        "It's used the next time results are worked out.",
    ),
    "rule-refused": Notice("decide", "success", "The rule is refused.", "It hides nothing."),
    "file-discarded": Notice("decide", "success", "The file is discarded."),
    # Sign-in security
    "codes-saved": Notice("two_factor_manage", "success", "Noted: your recovery codes are saved."),
    "two-factor-off": Notice(
        "two_factor_manage",
        "warning",
        "Two-factor sign-in is off.",
        "Until it's on again, your password alone is enough to get in.",
    ),
}


def say_done(code: str, **query: str) -> HttpResponseRedirect:
    """Back to the code's page, which says so. `query` is what else the page needs."""
    return HttpResponseRedirect(f"{reverse(DONE[code].page)}?{urlencode({**query, 'done': code})}")


def done_notice(request) -> Notice | None:
    """What this page should say was done, if anything. Never on a form's answer, which is about
    that form."""
    if getattr(request, "method", "") != "GET":
        return None
    notice = DONE.get(request.GET.get("done", ""))
    match = getattr(request, "resolver_match", None)
    return notice if notice and notice.page == getattr(match, "url_name", None) else None
