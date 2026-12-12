"""What's wrong with a form that was sent, each problem with the field it's about if it has one,
so the page can list them at the top, each linking to its field, and say each one beside its field
(U.2b of plans/ui-polish-plan-2026-12-12.md)."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from checker.report import Shown, visible


def _sentence(text: str, like: str) -> str:
    """Words already made visible stay marked so, or the page would cut them again, shorter."""
    sentence = text if text.endswith((".", "?", "!", "…")) else f"{text}."
    return Shown(sentence) if isinstance(like, Shown) else sentence


@dataclass(frozen=True)
class Problem:
    """`words` say what's wrong. `field` is the form field it's about, if any, and `label` that
    field's label, for the list at the top: beside the field, the label is already showing."""

    words: str
    field: str = ""
    label: str = ""

    @property
    def sentence(self) -> str:
        """For the list at the top of the form and for the record."""
        return _sentence(f"{self.label}: {self.words}" if self.label else self.words, self.words)

    @property
    def beside(self) -> str:
        """For beside its field."""
        return _sentence(self.words[:1].upper() + self.words[1:], self.words)


class FormProblem(ValueError):
    """What's wrong, in words for the page: one message, or `problems` field by field."""

    def __init__(self, words: str = "", *, problems: Sequence[Problem] = ()):
        self.problems = tuple(problems) or (Problem(words),)
        # One message is kept exactly as it came, as the record has always had it.
        super().__init__(" ".join(problem.sentence for problem in problems) if problems else words)


def on_form(problems: Iterable[Problem], fields: Sequence[str]) -> tuple[Problem, ...]:
    """In the order of the form's `fields`, after those about no one field. A problem about a
    field this form doesn't show can't link to it: it keeps its label and is only listed."""
    place = {field: at for at, field in enumerate(fields)}
    kept = [
        problem
        if not problem.field or problem.field in place
        else Problem(problem.words, label=problem.label)
        for problem in problems
    ]
    return tuple(sorted(kept, key=lambda problem: place.get(problem.field, -1)))


def as_problems(found) -> tuple[Problem, ...]:
    """A page's problems from a tuple of them, or from one message, or none."""
    if not found:
        return ()
    if isinstance(found, str):
        return (Problem(found),)
    return tuple(found)


def in_form(problems: Iterable[Problem], form: str) -> tuple[Problem, ...]:
    """For a page with several forms: each form's boxes carry its name, and so do its problems."""
    return tuple(
        Problem(problem.words, f"{form}{problem.field}", problem.label)
        if problem.field
        else problem
        for problem in problems
    )


def beside_fields(problems: Iterable[Problem]) -> dict[str, str]:
    """Each field's problems, in words for beside it."""
    said: dict[str, list[str]] = {}
    for problem in problems:
        if problem.field:
            said.setdefault(problem.field, []).append(problem.beside)
    # Each made visible once, then marked so: joined, they'd otherwise be filtered again.
    return {
        field: Shown(" ".join(visible(part, 800) for part in words))
        for field, words in said.items()
    }
