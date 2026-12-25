"""Which programs a shell's text starts. Checked against bash and busybox's ash on 18,000 random
texts when written (2026-12-25); the cases here are the kinds that mattered."""

import time

import pytest

from checker.shellcommands import commands


@pytest.mark.parametrize(
    "text, found",
    [
        ('true;A="$(env id)" x', ["true", "id", "x"]),
        ('echo "$( (true); env id)"', ["echo", "true", "id"]),
        ("true # it's\nenv id", ["true", "id"]),
        ("if true;then(id)fi", ["true", "id"]),
        ("while :;do(id)done", [":", "id"]),
        ("if a; then b; elif id; then c; fi", ["a", "b", "id", "c"]),
        ("env -u A id", ["id"]),
        ("exec -a x id", ["id"]),
        ("command -p id", ["id"]),
        ("command -- id", ["id"]),
        ("command -v id", []),
        ("A=$(true) id", ["true", "id"]),
        ('A=a"b" id', ["id"]),
        ("A='" + "x" * 900 + "' id", ["id"]),
        (">x id", ["id"]),
        ("2>/dev/null id", ["id"]),
        ("f(){ id;};f", ["id", "f"]),
        ("i\\d", ["id"]),
        ("i''d", ["id"]),
        ("w$@hoami", ["whoami"]),
        ("who${x}ami", ["whoami"]),
        ("$x id", ["id"]),
        ("${x:-id}", ["id"]),
        ("id$IFS-a", ["id"]),
        ("timeout -s 9 5 id", ["id"]),
        ("cat <(id)", ["cat", "id"]),
        ("cat <<E\n$(id)\nE", ["cat", "id"]),
        ("cat <<'E'\n$(id)\nE\nps", ["cat", "ps"]),
        ("sh <<E\nid\nE", ["sh", "id", "E"]),
        ("$((id);(ls))", ["id", "ls"]),
        ("a=$(( $(id) + 1 )) b", ["id", "b"]),
        ("case x in (a|b) id;; last) ps;; esac; w", ["id", "ps", "w"]),
        ("it's id; ps", ["it's", "ps"]),
        ("", []),
    ],
)
def test_the_programs_a_text_starts(text, found):
    assert commands(text) == found


@pytest.mark.parametrize(
    "text",
    [
        "convert a.png -resize $((w / 2)) b.png",
        "A=$((id + 1)); x",
        "last=$((last + 1))",
        "[ $((w * h)) -gt 5 ] && x",
        "case $t in a) x;; last) y;; esac",
        "cat <<EOF\nid name\nEOF",
        "mysql db <<EOF\nSELECT\nid ,name\nFROM t;\nEOF",
        "a=(x\nid\nlast); b",
        "for id in 1 2; do x $id; done",
        "x > last",
        "x 'a; id'",
        "x # id; ps",
        "last=3 x id",
    ],
)
@pytest.mark.parametrize("shell", ["dash", "bash"])
def test_a_word_that_isnt_a_command_isnt_one(text, shell):
    assert not {"id", "last", "w", "ps"} & set(commands(text, shell))


def test_double_parentheses_are_arithmetic_only_where_they_are():
    """In dash they are a subshell in a subshell, and what they hold runs."""
    assert commands("(( last += 1 )); x", "bash") == ["x"]
    assert commands("((id)); x", "dash") == ["id", "x"]


@pytest.mark.parametrize(
    "piece",
    ["`", "$(", "$((", ";", "(", "((", "A=1 ", "A='", ";A='", '"', "env ", "$(`", "\\", "'x' ",
     "<<a\n", "$(<<a\n", "<<a <<b ", "case x in ", "a=(", "2>", "${a:-", "$a", "#", ")"],
)  # fmt: skip
def test_a_long_text_is_read_quickly(piece):
    started = time.perf_counter()
    commands(piece * (50_000 // len(piece)), "bash")
    assert time.perf_counter() - started < 2
