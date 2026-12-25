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
        # The re-review's (2026-12-25): each hid what followed, or took an argument for a command.
        ("case a in a) for i in 1; do (id); done;; esac", ["for", "id"]),
        ("case a in a) x in; (id);; esac", ["x", "id"]),
        ('x "$(case a in a) y;; esac)"; (id); x ""', ["x", "y", "id", "x"]),
        ("x $(case $t in a) y;; esac) last", ["x", "y"]),
        ("env - id", ["id"]),
        ("env a.b=1 id", ["id"]),
        ("env -S 'A=1 id -a'", ["id"]),
        ("env -iu A id", ["id"]),
        ("f () { id; }; f", ["f", "id", "f"]),
        ("if (a) then id; fi", ["a", "id"]),
        ("x `y # z` && (id)", ["x", "y", "id"]),
        ("x `y \\`id\\``", ["x", "y", "id"]),
        ("x $z#;(id)", ["x", "id"]),
        ("who${x%y}ami", ["whoami"]),
        ("${x:=id}", ["id"]),
        ("$(:) id", [":", "id"]),
        ("{id,-a}", ["id"]),
        ("(cat <<E) | x\nid ,name\nE", ["cat", "x"]),
        ("'if' id", ["if"]),
        # The third review's: a word before one of the shell's own, and a variable's long default.
        ("a=1 case x in; id", ["case", "id"]),
        (">f case x in; id", ["case", "id"]),
        ("$z case x in; id", ["case", "id"]),
        ("echo ${u:-a # b `id`}", ["echo", "id"]),
        ("cat ${u:-# `id`}; ps", ["cat", "id", "ps"]),
        ("${u:-id -a}", ["id"]),
        ("${1:-id}", ["id"]),
        ("${u:-${v:-i\\d} x} y", ["id"]),
        ('"${u:-a b}" id', ["a b"]),
        ("x ${u:-;} last", ["x"]),
        ('x ${u:-"a"}; id', ["x", "id"]),
        ('x ${u:-"a b"} | id', ["x", "id"]),
        ('x ${u:+"a"}\nid', ["x", "id"]),
        ('${u:-"a"}; id', ["a", "id"]),
        ("${u:-''}; id", ["", "id"]),
        ("a=${u:-b c} id", ["id"]),
        ("a=x$IFS-y id", ["id"]),
        ('${u%"z z"}id', ["id"]),
        ("case ${u% z} in a) id;; last) ps;; esac", ["id", "ps"]),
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


@pytest.mark.parametrize(
    "text, found",
    [
        ("if ((w > 5 && last < 3)) then x; fi", ["x"]),
        ("for ((w=0;w<3;w++)) do id; done", ["for", "id"]),
        ("[[ $a =~ ^(id|last)$ ]] && x", ["x"]),
        ("if [[ a ]] then id; fi", ["id"]),
        ("[[ $(id) ]]", ["id"]),
        ("a=1 [[ x; id", ["[[", "id"]),
        ("exec [[ x; id", ["[[", "id"]),
        ("time [[ a ]] && id", ["id"]),
        ("echo ${u:-<(id)}", ["echo", "id"]),
        ("x $'\\'' ; (id) ; x ''", ["x", "id", "x"]),
        ("$'\\x69d'", ["id"]),
    ],
)
def test_what_only_bash_has(text, found):
    assert commands(text, "bash") == found


def test_sh_may_be_either_shell():
    """They read a quote after a dollar sign differently: what either would start counts."""
    assert "id" in commands("x $'\\'' ; (id) ; x ''")
    assert "id" in commands("[[ a || (id) ]]"), "dash has no [["


def test_double_parentheses_are_arithmetic_only_where_they_are():
    """In dash they are a subshell in a subshell, and what they hold runs."""
    assert commands("(( last += 1 )); x", "bash") == ["x"]
    assert commands("((id)); x", "dash") == ["id", "x"]


@pytest.mark.parametrize(
    "piece",
    ["`", "$(", "$((", ";", "(", "((", "A=1 ", "A='", ";A='", '"', "env ", "$(`", "\\", "'x' ",
     "<<a\n", "$(<<a\n", "<<a <<b ", "case x in ", "a=(", "2>", "${a:-", "$a", "#", ")",
     "((<<a", "a[]=()", "\\`", "[[ (", "{a,", "${a ", "${a:-b ", "a=${b c}", "a=b$IFS"],
)  # fmt: skip
def test_a_long_text_is_read_quickly(piece):
    started = time.process_time()
    commands(piece * (50_000 // len(piece)), "bash")
    assert time.process_time() - started < 2
