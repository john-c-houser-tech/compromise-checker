"""Which programs a shell's command text starts, read as a shell reads it: enough of its
grammar to see past what can stand before a command (a subshell, a variable set for it, `env`),
and not to take for one what isn't (a word in quotes, arithmetic, a `case` pattern, a here
document). The text comes from a server that may have been broken into, so it is read once,
from start to end, in time in step with its length, and anything odd is read on, never refused.

A variable counts as holding nothing, so `who$xami` is whoami; a name one does hold, or
`eval`'s text, isn't seen."""

from __future__ import annotations

import functools
import re

_ASSIGNED = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=")
# A variable's use, and the plain text it stands for when it holds nothing.
_NAMED = r"(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+|[@*#?!$-])"
_VARIABLE = re.compile(
    r"\$(?:\{" + _NAMED + r":?[-=]([\w./-]*)\}"
    r"|\{[!#]?" + _NAMED + r"(?!:?[-=])(?:[%#/^,:+?@\[][^{}<>'\"`$\\\s]*)?\}"
    r"|[A-Za-z_][A-Za-z0-9_]*|[0-9@*#?!$-])"
)
# The start of one with more in it than plain text; and with a value for when it holds nothing.
_OPENED = re.compile(r"\$\{(?:[!#]?" + _NAMED + r")?")
_GIVEN = re.compile(r"\$\{" + _NAMED + r":?[-=]")
_COMMENT_ENDS = re.compile(r"[`\n]")
_NO_ARGUMENTS = re.compile(r"\(\s*\)")  # after a function's name
_BRACES = re.compile(r"([^{}]*)\{([^{},]*),[^{}]*\}([^{}]*)")  # {id,-a}: bash makes it `id -a`
# A substitution whose quotes hold no parenthesis, so that counting them finds its end.
_SIMPLE = re.compile(r"\$\((?:[^()'\"\\`]|'[^'()]*'|\"[^\"()`\\]*\")*+\)")
_ESCAPED = re.compile(r"\\(?:x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|([0-7]{1,3})|(.))", re.DOTALL)
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r"}
_ANSI = re.compile(r"\$'((?:[^'\\]|\\.)*+)'", re.DOTALL)
_SPACE = {"$IFS", "${IFS}"}  # unquoted, it parts words as a space does
# The shell's own words that a command follows.
_KEYWORDS = {"if", "then", "elif", "else", "while", "until", "do", "!", "{", "}", "fi", "done",
             "esac", "coproc"}  # fmt: skip
# Programs that run the command after their options: the options that take a value.
_WRAPPERS: dict[str, set[str]] = {
    "env": {"-u", "--unset", "-C", "--chdir"},
    "exec": {"-a"},
    "command": set(),
    "builtin": set(),
    "nohup": set(),
    "setsid": set(),
    "time": {"-f", "--format", "-o", "--output"},
    "nice": {"-n", "--adjustment"},
    "stdbuf": {"-i", "-o", "-e", "--input", "--output", "--error"},
    "timeout": {"-s", "--signal", "-k", "--kill-after"},
}
_SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "busybox"}
# Shells where `((…))` alone is arithmetic. In others (dash) it is a subshell in a subshell.
_ARITHMETIC = {"bash", "rbash", "zsh", "ksh", "ksh93", "mksh"}
# Here documents whose end is looked for. Each look can read to the text's end; past this many
# their text is read as commands.
MAX_DOCUMENTS = 50


class _Frame:
    """One level of the text: the whole, a subshell, a substitution, a quoted string."""

    __slots__ = ("assigns", "awaits", "base", "begun", "case", "dropped", "end", "expects",
                 "given", "here", "kind", "loop", "pattern", "quoted", "redirects", "skip",
                 "splits", "started", "test", "word", "wrapper")  # fmt: skip

    def __init__(self, kind: str, expects: bool = True, end: int = -1) -> None:
        self.kind = kind
        self.expects = expects  # whether the next word is a command
        self.end = end  # where arithmetic or a here document ends
        self.word: list[str] = []
        self.started = False  # a word is, even an empty one ('')
        self.assigns: bool | None = None  # it sets a variable, so nothing in it parts words
        self.begun = False  # something stood before the next word: `case` is then only a name
        self.base = self  # the level whose word a string's or a variable's text goes into
        self.given: list[bool] = []  # `${`s open, and whether their text is used
        self.dropped = 0  # how many of them it isn't
        self.quoted = False  # part of it is, so it is none of the shell's own words
        self.wrapper: str | None = None  # env, exec…, whose command is still to come
        self.skip = 0  # words before it that aren't it
        self.redirects = False  # the next word is a file's name
        self.splits = False  # the next word is itself words (env -S)
        self.loop = False  # the last word was `for`
        self.test = False  # between bash's `[[` and `]]`
        self.case = 0  # `case`s not ended
        self.awaits = 0  # after `case`: 2, its word is to come; 1, its `in`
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


def _unescaped(match: re.Match[str]) -> str:
    """One escape in $'…'."""
    code, wide, octal, char = match.groups()
    if char is not None:
        return _ESCAPES.get(char, char)
    return chr(int(code or wide, 16) if code or wide else int(octal, 8))


def commands(text: str, shell: str = "sh") -> list[str]:
    """The names of the programs `text` starts, in order. `shell`: the one that reads it."""
    return read(text, shell)[0]


def read(text: str, shell: str = "sh") -> tuple[list[str], bool]:
    """Those names, and whether something in it can be read in more than one way: a `((` that may
    be arithmetic, where bash runs what is in backticks even in single quotes, or may not."""
    names, unclear = _read(text, shell)
    return list(names), unclear


@functools.lru_cache(maxsize=64)  # one command is asked about several times in a row
def _read(text: str, shell: str) -> tuple[tuple[str, ...], bool]:
    if shell in _ARITHMETIC or shell == "dash" or "$'" not in text:
        reader = _Reader(text, shell, shell in _ARITHMETIC)
        return tuple(reader.read()), reader.unclear
    # `sh` may be bash or dash, which read $'…' differently: what either would start.
    one, other = _Reader(text, shell, True), _Reader(text, shell, False)
    return (*one.read(), *other.read()), one.unclear or other.unclear


class _Reader:
    def __init__(self, text: str, shell: str, ansi: bool) -> None:
        self.text = text
        self.ansi = ansi  # whether $'…' has escapes in it
        self.braces = shell in _ARITHMETIC or shell == "sh"  # it is bash, or may be
        self.names: list[str] = []
        self.runs_shell = False  # whether one of them is a shell
        self.unclear = False  # see read()
        self.documents = 0  # here documents looked for
        self.closes = _closing(text)
        self.last_double = text.rfind('"')
        self.last_single = text.rfind("'")
        self.arithmetic = shell in _ARITHMETIC
        # How many characters no arithmetic has, up to each place: quotes, and what ends a
        # command (which a `for ((;;))` has). Those in a substitution within it are its own.
        self.quotes, self.ends = [0], [0]
        for char in _SIMPLE.sub(lambda m: " " * len(m.group()), text):
            self.quotes.append(self.quotes[-1] + (char in "'\"\\"))
            self.ends.append(self.ends[-1] + (char in ";\n"))
        self.stack = [_Frame("top")]
        self.ticks = {"`": 0, "\\`": 0}  # backticks open, and escaped ones within them

    def _push(self, kind: str, expects: bool = True, end: int = -1) -> None:
        frame = _Frame(kind, expects, end)
        if kind in ('"', "${"):
            above = self.stack[-1]
            # What stands in a part that isn't used goes into the string's own word, and nowhere.
            frame.base = frame if above.dropped else above.base
        self.stack.append(frame)
        if kind in self.ticks:
            self.ticks[kind] += 1

    def _pop(self) -> None:
        self._word_ends()
        ended, f = self.stack.pop(), self.stack[-1]
        if ended.kind in self.ticks:
            self.ticks[ended.kind] -= 1
        if ended.kind == "(":  # a subshell, which `then` can follow
            f.here += ended.here
        else:
            f.started = True  # part of the word it stands in

    def _sums_end(self, at: int, loop: bool = False) -> int:
        """Where the arithmetic opened by the `((` at `at` ends, or -1 if it isn't any."""
        inner, outer = self.closes.get(at + 1, -1), self.closes.get(at, -1)
        if inner >= 0 and outer == inner + 1 and self.quotes[outer] == self.quotes[at]:
            if loop or self.ends[outer] == self.ends[at]:
                return outer
        self.unclear = True
        return -1

    def _starts(self, f: _Frame, word: str) -> None:
        """`word` is a command's name."""
        if self.braces and (braces := _BRACES.fullmatch(word)):
            word = "".join(braces.groups())
        if not word and not f.quoted:
            f.begun = True
            return  # a substitution alone, which may give nothing: the next word is the name then
        self.names.append(_name(word))
        self.runs_shell = self.runs_shell or self.names[-1] in _SHELLS
        f.expects, f.wrapper = False, None

    def _split(self, f: _Frame, words: str) -> None:
        """The words `env -S` was given as one."""
        for word in words.split():
            if "=" not in word and not word.startswith("-"):
                self._starts(f, word)
                return

    def _word_ends(self, f: _Frame | None = None) -> None:
        f = f or self.stack[-1]
        if not f.started:
            return
        f.assigns = None
        word, f.word, f.started = "".join(f.word), [], False
        own = "" if f.quoted else word  # what may be one of the shell's own words
        loop, f.loop = f.loop, False
        if f.redirects:
            f.redirects, f.loop = False, loop
        elif f.test:
            if own == "]]":
                f.test, f.expects, f.begun = False, True, False  # `then` can follow
        elif f.pattern:
            if own == "esac":
                f.pattern, f.case = False, f.case - 1
        elif f.awaits:
            f.awaits -= 1
            f.pattern = not f.awaits and own == "in"
        elif not f.expects:
            pass
        elif f.skip:
            f.skip -= 1
        elif f.splits:
            f.splits = False
            self._split(f, word)
        elif _ASSIGNED.match(word) or (f.wrapper == "env" and "=" in word and word[0] != "-"):
            f.begun = True
        elif f.wrapper and word.startswith("-"):
            self._option(f, word)
            f.begun = f.begun or word != "-p"  # bash's own `time` takes this one
        elif f.wrapper == "timeout" and word[:1] in tuple("0123456789."):
            pass  # how long
        elif own == "case" and not f.begun:
            f.case, f.awaits, f.expects = f.case + 1, 2, False
        elif own == "esac" and f.case:
            f.case -= 1
        elif own == "function":
            f.skip = 1
        elif own in _KEYWORDS:
            f.wrapper = None
        elif _name(word) in _WRAPPERS:
            f.wrapper = _name(word)
            f.begun = f.begun or own != "time" or not self.arithmetic
        elif own == "[[" and self.arithmetic and not f.begun:
            f.test, f.wrapper = True, None
        else:
            f.loop = own in ("for", "select")
            self._starts(f, word)
        f.quoted = False

    def _option(self, f: _Frame, word: str) -> None:
        """An option of a program that runs what comes after its options."""
        valued = _WRAPPERS[f.wrapper or ""]
        if f.wrapper == "command" and re.fullmatch(r"-p*[vV][pvV]*", word):
            f.expects, f.wrapper = False, None  # `command -v ps` only asks where ps is
        elif f.wrapper == "env" and (found := re.match(r"-[iv0]*S|--split-string(?:=|$)", word)):
            if rest := word[found.end() :]:
                self._split(f, rest)
            else:
                f.splits = True
        elif word.startswith("--"):
            f.skip += word in valued
        else:  # the first letter that takes a value takes the rest, or the next word
            first = next((i for i, x in enumerate(word) if i and f"-{x}" in valued), 0)
            f.skip += first == len(word) - 1 and first > 0

    def _command_ends(self) -> None:
        self._word_ends()
        f = self.stack[-1]
        f.redirects, f.wrapper, f.skip, f.splits, f.loop = False, None, 0, False, False
        f.begun = False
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
            if f.kind == "${":
                at = self._in_variable(at)
            else:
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
            self._push("$(")
            return at + 2
        # Within backticks, escaped ones are the next level.
        for tick in ("\\`",) if self.ticks["`"] and text.startswith("\\`", at) else ("`",):
            if text.startswith(tick, at):
                if self.ticks[tick]:
                    while self.stack[-1].kind != tick:
                        self._pop()
                    self._pop()
                else:
                    self._push(tick)
                return at + len(tick)
        return at

    def _variable(self, at: int) -> int:
        """Past a variable at `at`, or into it, or `at` itself if none is there."""
        text, top, frame = self.text, self.stack[-1], self.stack[-1].base
        found = _VARIABLE.match(text, at)
        if not found and not text.startswith("${", at):
            return at
        if frame.assigns is None:
            word = "".join(frame.word)
            frame.assigns = frame.expects and not frame.wrapper and bool(_ASSIGNED.match(word))
        frame.begun = True
        if frame.awaits == 2:
            frame.started = True  # `case $x in`: its word, if an empty one
        if not found:
            given = _GIVEN.match(text, at)
            if top.kind != "${":
                self._push("${", False)
                top = self.stack[-1]
            top.given.append(bool(given))
            top.dropped += not given
            return given.end() if given else at + len(_OPENED.match(text, at)[0])
        if found.group(1):
            if not top.dropped:
                frame.word.append(found.group(1))
                frame.started = True
        elif found.group() in _SPACE and self._parts(top):
            self._word_ends(frame)
        return found.end()

    def _parts(self, top: _Frame) -> bool:
        """Whether a space that a variable gives here would end a word."""
        if top.kind == '"' or (top.kind == "${" and self.stack[-2].kind == '"') or top.dropped:
            return False
        return not top.base.assigns and top.base.awaits != 2

    def _in_variable(self, at: int) -> int:
        """In `${x:-…}`: its text stands for the variable, spaces and all, and nothing in it but
        quotes and substitutions means anything to the shell."""
        text, f = self.text, self.stack[-1]
        if (after := self._substitutes(at)) != at or (after := self._variable(at)) != at:
            return after
        char, quoted = text[at], self.stack[-2].kind == '"'
        if char == "}":
            f.dropped -= not f.given.pop()
            if not f.given:
                self.stack.pop()
            return at + 1
        if char in "<>" and text.startswith("(", at + 1) and not quoted:
            self._push("$(")
            return at + 2
        if char == '"' and self.last_double > at:
            if not f.dropped:
                f.base.started = f.base.quoted = True
            self._push('"')
            return at + 1
        end = at + 1
        if char == "\\":
            char, end = text[at + 1 : at + 2], at + 2
        elif char == "'" and self.last_single > at and not (quoted and f.given[-1]):
            end = text.index("'", at + 1)
            char, end = text[at + 1 : end], end + 1
            f.base.quoted = f.base.quoted or not f.dropped
        elif char.isspace() and self._parts(f):
            self._word_ends(f.base)
            return end
        if not f.dropped:
            f.base.word.append(char)
            f.base.started = True
        return end

    def _quoted(self, at: int) -> int:
        """In double quotes, a here document or arithmetic, only substitutions mean anything."""
        after = self._substitutes(at)
        if after != at:
            return after
        f, char = self.stack[-1], self.text[at]
        if f.kind == '"' and (after := self._variable(at)) != at:
            return after
        if char == '"' and f.kind == '"':
            self.stack.pop()
            return at + 1
        if char == "\\":
            char, at = self.text[at + 1 : at + 2], at + 1
        if f.kind == '"':
            f.base.word.append(char)
        return at + 1

    def _plain(self, at: int) -> int:
        text = self.text
        after = self._substitutes(at)
        if after != at:
            return after
        f, char = self.stack[-1], text[at]
        if (after := self._variable(at)) != at:
            return after
        if char == "$" and text.startswith(("'", '"'), at + 1):
            if self.ansi and (found := _ANSI.match(text, at)):
                f.word.append(_ESCAPED.sub(_unescaped, found.group(1)))
                f.started = f.quoted = True
                return found.end()
            return at + 1  # the quotes alone matter here
        if char == "\\":
            if text.startswith("\n", at + 1):
                return at + 2  # a line carried on
            f.quoted = True
            f.word.append(text[at + 1 : at + 2])
            f.started = True
            return at + 2
        if char == "'" and self.last_single > at:
            end = text.index("'", at + 1)
            f.word.append(text[at + 1 : end])
            f.started = f.quoted = True
            return end + 1
        if char == '"' and self.last_double > at:
            f.started = f.quoted = True
            self._push('"')
            return at + 1
        if char == "#" and not f.started and (not at or text[at - 1] in " \t\n;&|()<>`"):
            found = _COMMENT_ENDS.search(text, at)
            while found and found.group() == "`" and not self.ticks["`"]:
                found = _COMMENT_ENDS.search(text, found.end())
            return found.start() if found else len(text)
        if char == "\n":
            self._command_ends()
            return self._line_ends(at + 1)
        if char.isspace():
            self._word_ends()
            return at + 1
        if f.test and char in ";&|<>()":
            self._word_ends()
            f.test = f.test and char != ";"  # no test has one: it wasn't one
            if f.test and not text.startswith(("<(", ">("), at):
                return at + 1  # in a test these start nothing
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
        f.begun = True
        if text.startswith("(", at + 1):  # <(…): its commands run
            self._push("$(")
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
        if f.started and _ASSIGNED.fullmatch("".join(f.word)):  # a list: names=(id ls)
            f.word = ["a="]
            self._push("array", False)
            return at + 1
        if empty := _NO_ARGUMENTS.match(text, at):  # a function: what it does comes next
            if f.expects:
                f.word, f.started, f.quoted = [], False, False
            self._word_ends()
            f.expects, f.begun = True, False
            return empty.end()
        self._word_ends()
        if self.braces and (f.expects or f.loop) and text.startswith("((", at):
            end = self._sums_end(at, f.loop)  # for `sh`, only to see whether it's unclear
            if end >= 0 and self.arithmetic:
                f.expects = True  # `then` or `do` can follow
                self._push("sum", False, end + 1)
                return at + 2
        self._push("(")
        return at + 1

    def _closed(self, at: int) -> int:
        f = self.stack[-1]
        self._word_ends()
        if f.pattern:
            f.pattern, f.expects, f.begun = False, True, False
        elif f.kind in ("(", "$(", "array"):
            self._pop()
        else:
            self._command_ends()
        return at + 1
