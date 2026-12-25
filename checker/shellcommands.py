"""Which programs a shell's command text starts, read as a shell reads it: enough of its
grammar to see past what can stand before a command (a subshell, a variable set for it, `env`),
and not to take for one what isn't (a word in quotes, arithmetic, a `case` pattern, a here
document). The text comes from a server that may have been broken into, so it is read once,
from start to end, in time in step with its length, and anything odd is read on, never refused.

A variable counts as holding nothing, so `who$xami` is whoami; a name one does hold, or
`eval`'s text, isn't seen."""

from __future__ import annotations

import re

_ASSIGNED = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=")
# A variable's use, and the plain text it stands for when it holds nothing.
_VARIABLE = re.compile(
    r"\$(?:\{[A-Za-z0-9_@*#?!]*\}|\{[A-Za-z_][A-Za-z0-9_]*:?-([\w./-]*)\}"
    r"|[A-Za-z_][A-Za-z0-9_]*|[0-9@*#?!$-])"
)
_SPACE = {"$IFS", "${IFS}"}  # unquoted, it parts words as a space does
# The shell's own words that a command follows.
_KEYWORDS = {"if", "then", "elif", "else", "while", "until", "do", "!", "{", "}", "fi", "done",
             "esac", "coproc"}  # fmt: skip
# Programs that run the command after their options: the options that take a value, and how
# many words come before the command.
_WRAPPERS: dict[str, tuple[set[str], int]] = {
    "env": ({"-u", "--unset", "-C", "--chdir"}, 0),
    "exec": ({"-a"}, 0),
    "command": (set(), 0),
    "builtin": (set(), 0),
    "nohup": (set(), 0),
    "setsid": (set(), 0),
    "time": ({"-f", "--format", "-o", "--output"}, 0),
    "nice": ({"-n", "--adjustment"}, 0),
    "stdbuf": ({"-i", "-o", "-e", "--input", "--output", "--error"}, 0),
    "timeout": ({"-s", "--signal", "-k", "--kill-after"}, 1),
}
_SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "busybox"}
# Shells where `((…))` alone is arithmetic. In others (dash) it is a subshell in a subshell.
_ARITHMETIC = {"bash", "rbash", "zsh", "ksh", "ksh93", "mksh"}
# Here documents whose end is looked for. Each look can read to the text's end; past this many
# their text is read as commands.
MAX_DOCUMENTS = 50
_NOT_ARITHMETIC = "'\"\\;\n"


class _Frame:
    """One level of the text: the whole, a subshell, a substitution, a quoted string."""

    __slots__ = ("case", "end", "expects", "here", "kind", "pattern", "redirects", "skip",
                 "started", "word", "wrapper")  # fmt: skip

    def __init__(self, kind: str, expects: bool = True, end: int = -1) -> None:
        self.kind = kind
        self.expects = expects  # whether the next word is a command
        self.end = end  # where arithmetic or a here document ends
        self.word: list[str] = []
        self.started = False  # a word is, even an empty one ('')
        self.wrapper: str | None = None  # env, exec…, whose command is still to come
        self.skip = 0  # words before it that aren't it
        self.redirects = False  # the next word is a file's name
        self.case = 0  # `case`s not ended
        self.pattern = False  # in a `case`, where its patterns stand
        self.here: list[tuple[str, bool, bool]] = []  # here documents to come: see _here


def _closing(text: str) -> dict[int, int]:
    """Where each `(` closes, by count alone."""
    opened, closes = [], {}
    for at, char in enumerate(text):
        if char == "(":
            opened.append(at)
        elif char == ")" and opened:
            closes[opened.pop()] = at
    return closes


def _name(word: str) -> str:
    return word.removesuffix(" (deleted)").rsplit("/", 1)[-1]


def commands(text: str, shell: str = "sh") -> list[str]:
    """The names of the programs `text` starts, in order. `shell`: the one that reads it."""
    return _Reader(text, shell).read()


class _Reader:
    def __init__(self, text: str, shell: str) -> None:
        self.text = text
        self.names: list[str] = []
        self.runs_shell = False  # whether one of them is a shell
        self.documents = 0  # here documents looked for
        self.closes = _closing(text)
        self.last_double = text.rfind('"')
        self.last_single = text.rfind("'")
        self.arithmetic = shell in _ARITHMETIC
        self.odd = [0]  # how many characters no arithmetic has, up to each place
        for char in text:
            self.odd.append(self.odd[-1] + (char in _NOT_ARITHMETIC))
        self.stack = [_Frame("top")]
        self.ticks = 0  # backticks open

    def _push(self, kind: str, expects: bool = True, end: int = -1) -> None:
        self.stack.append(_Frame(kind, expects, end))
        self.ticks += kind == "`"

    def _pop(self) -> None:
        self._word_ends()
        self.ticks -= self.stack.pop().kind == "`"
        self.stack[-1].started = True  # part of the word it stands in

    def _sums_end(self, at: int) -> int:
        """Where the arithmetic opened by the `((` at `at` ends, or -1 if it isn't any."""
        inner, outer = self.closes.get(at + 1, -1), self.closes.get(at, -1)
        if inner < 0 or outer != inner + 1 or self.odd[outer] != self.odd[at]:
            return -1
        return outer

    def _word_ends(self) -> None:
        f = self.stack[-1]
        if not f.started:
            return
        word, f.word, f.started = "".join(f.word), [], False
        if f.redirects:
            f.redirects = False
        elif f.pattern:
            if word == "esac":
                f.pattern, f.case = False, f.case - 1
        elif f.case and word == "in" and not f.expects:
            f.pattern = True
        elif not f.expects:
            return
        elif f.skip:
            f.skip -= 1
        elif _ASSIGNED.match(word):
            return
        elif f.wrapper and word.startswith("-") and word != "-":
            valued, _ = _WRAPPERS[f.wrapper]
            if f.wrapper == "command" and re.fullmatch(r"-p*[vV][pvV]*", word):
                f.expects, f.wrapper = False, None  # `command -v ps` only asks where ps is
            else:
                f.skip += word in valued
        elif f.wrapper and f.wrapper == "timeout" and word[:1] in "0123456789.":
            return  # how long
        elif word == "case":
            f.case, f.expects = f.case + 1, False
        elif word == "esac" and f.case:
            f.case -= 1
        elif word == "function":
            f.skip = 1
        elif word in _KEYWORDS:
            f.wrapper = None
        elif _name(word) in _WRAPPERS:
            f.wrapper = _name(word)
        else:
            if word:  # one made of a substitution alone has no name to give
                self.names.append(_name(word))
                self.runs_shell = self.runs_shell or self.names[-1] in _SHELLS
            f.expects, f.wrapper = False, None

    def _command_ends(self) -> None:
        self._word_ends()
        f = self.stack[-1]
        f.redirects, f.wrapper, f.skip = False, None, 0
        if f.kind != "array":
            f.expects = True

    def _here(self, at: int) -> int:
        """A `<<` at `at`: its ending word is noted, and its text is read at the line's end."""
        text, f = self.text, self.stack[-1]
        at += 2
        tabs = text.startswith("-", at)
        found = re.compile(r"[ \t]*((?:'[^'\n]*'|\"[^\"\n]*\"|\\.|[^\s;&|<>()'\"\\])+)").match(
            text, at + tabs
        )
        if not found:
            return at + tabs
        word = found.group(1)
        plain = re.sub(r"['\"\\]", "", word)
        f.here.append((plain, tabs, plain == word))
        return found.end()

    def _line_ends(self, at: int) -> int:
        """The here documents asked for on a line, whose text starts after it, at `at`. A
        shell's is commands, read on as such; another program's is only text, though what is
        substituted in it still runs."""
        f = self.stack[-1]
        waiting, f.here = f.here, []
        self.documents += len(waiting)
        if not waiting or self.runs_shell or self.documents > MAX_DOCUMENTS:
            return at
        documents = []
        for word, tabs, expanded in waiting:
            start = at
            while at < len(self.text):
                end = self.text.find("\n", at)
                end = len(self.text) if end < 0 else end
                line = self.text[at:end]
                at = min(end + 1, len(self.text))
                if (line.lstrip("\t") if tabs else line) == word:
                    break
            if expanded:
                documents.append((start, at))
        if documents:
            # One after another, so the ones between that aren't expanded are read as well.
            self._push("here", False, documents[-1][1])
            return documents[0][0]
        return at

    def read(self) -> list[str]:
        text, at = self.text, 0
        while at < len(text):
            f = self.stack[-1]
            if f.end >= 0 and at >= f.end:
                self.stack.pop()
                continue
            at = self._quoted(at) if f.kind in ('"', "here", "sum") else self._plain(at)
        while len(self.stack) > 1:
            self._pop()
        self._word_ends()
        return self.names

    def _substitutes(self, at: int) -> int:
        """Past a `$(` or a backtick at `at`, or `at` itself if neither is there."""
        text = self.text
        if text.startswith("$((", at) and (end := self._sums_end(at + 1)) >= 0:
            self.stack[-1].started = True
            self._push("sum", False, end + 1)
            return at + 3
        if text.startswith("$(", at):
            self._push("(")
            return at + 2
        if text.startswith("`", at):
            if self.ticks:
                while self.stack[-1].kind != "`":
                    self._pop()
                self._pop()
            else:
                self._push("`")
            return at + 1
        return at

    def _variable(self, at: int, frame: _Frame) -> int:
        """Past a variable at `at`, or `at` itself if none is there."""
        found = _VARIABLE.match(self.text, at)
        if not found:
            return at
        if found.group(1):
            frame.word.append(found.group(1))
            frame.started = True
        elif frame is self.stack[-1] and found.group() in _SPACE:
            self._word_ends()
        return found.end()

    def _quoted(self, at: int) -> int:
        """In double quotes, a here document or arithmetic, only substitutions mean anything."""
        after = self._substitutes(at)
        if after != at:
            return after
        f, char = self.stack[-1], self.text[at]
        if f.kind == '"' and (after := self._variable(at, self.stack[-2])) != at:
            return after
        if char == '"' and f.kind == '"':
            self.stack.pop()
            return at + 1
        if char == "\\":
            char, at = self.text[at + 1 : at + 2], at + 1
        if f.kind == '"':
            self.stack[-2].word.append(char)
        return at + 1

    def _plain(self, at: int) -> int:
        text = self.text
        after = self._substitutes(at)
        if after != at:
            return after
        f, char = self.stack[-1], text[at]
        if (after := self._variable(at, f)) != at:
            return after
        if char == "$" and text.startswith(("'", '"'), at + 1):
            return at + 1  # $'…': the quotes alone matter here
        if char == "\\":
            if text.startswith("\n", at + 1):
                return at + 2  # a line carried on
            f.word.append(text[at + 1 : at + 2])
            f.started = True
            return at + 2
        if char == "'" and self.last_single > at:
            end = text.index("'", at + 1)
            f.word.append(text[at + 1 : end])
            f.started = True
            return end + 1
        if char == '"' and self.last_double > at:
            f.started = True
            self._push('"')
            return at + 1
        if char == "#" and not f.started:
            end = text.find("\n", at)
            return len(text) if end < 0 else end
        if char == "\n":
            self._command_ends()
            return self._line_ends(at + 1)
        if char.isspace():
            self._word_ends()
            return at + 1
        if char in ";&|":
            if f.pattern and char == "|":
                self._word_ends()
                return at + 1
            self._command_ends()
            if f.case and text.startswith((";;", ";&"), at):
                f.pattern = True
                return at + 2
            return at + 1
        if char in "<>":
            return self._redirected(at)
        if char == "(":
            return self._opened(at)
        if char == ")":
            return self._closed(at)
        f.word.append(char)
        f.started = True
        return at + 1

    def _redirected(self, at: int) -> int:
        text, f = self.text, self.stack[-1]
        if f.started and "".join(f.word).isdecimal():
            f.word, f.started = [], False  # which file, as in 2>
        self._word_ends()
        if text.startswith("(", at + 1):  # <(…): its commands run
            self._push("(")
            return at + 2
        if text.startswith("<<", at) and not text.startswith("<<<", at):
            return self._here(at)
        while at < len(text) and text[at] in "<>&|":
            at += 1
        f.redirects = True
        return at

    def _opened(self, at: int) -> int:
        text, f = self.text, self.stack[-1]
        if f.pattern:
            return at + 1  # case x in (a) …
        if f.started:
            if _ASSIGNED.fullmatch("".join(f.word)):  # a list: names=(id ls)
                self._push("array", False)
                return at + 1
            empty = re.compile(r"\(\s*\)").match(text, at)
            if empty and f.expects:  # a function's name
                f.word, f.started = [], False
                return empty.end()
            self._word_ends()
        elif self.arithmetic and f.expects and text.startswith("((", at):
            end = self._sums_end(at)
            if end >= 0:
                f.expects = False
                self._push("sum", False, end + 1)
                return at + 2
        self._push("(")
        return at + 1

    def _closed(self, at: int) -> int:
        f = self.stack[-1]
        if f.pattern:
            self._word_ends()
            f.pattern, f.expects = False, True
        elif f.kind in ("(", "array"):
            self._pop()
        else:
            self._command_ends()
        return at + 1
