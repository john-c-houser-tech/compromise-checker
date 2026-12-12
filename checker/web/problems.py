"""What's wrong with a form that was sent, each problem with the field it's about if it has one,
so the page can list them at the top, each linking to its field, and say each one beside its field
(U.2b of plans/ui-polish-plan-2026-12-12.md)."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass


def _sentence(text: str) -> str:
    return text if text.endswith((".", "?", "!")) else f"{text}."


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
        return _sentence(f"{self.label}: {self.words}" if self.label else self.words)

    @property
    def beside(self) -> str:
        """For beside its field."""
        return _sentence(self.words[:1].upper() + self.words[1:])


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


def beside_fields(problems: Iterable[Problem]) -> dict[str, str]:
    """Each field's problems, in words for beside it."""
    said: dict[str, list[str]] = {}
    for problem in problems:
        if problem.field:
            said.setdefault(problem.field, []).append(problem.beside)
    return {field: " ".join(words) for field, words in said.items()}
