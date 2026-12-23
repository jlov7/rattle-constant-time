#!/usr/bin/env python3
"""Checks that scripts/audit.py can't be fooled in the ways that have been thought of so far.

AnTT never sees the program, and doesn't know what a certificate ought to claim, so the audit has to be right about both. Each
change here is made to every certificate that has what it changes. The audit has to refuse it, or say that something else is claimed.

usage: scripts/test_audit.py
"""
import re
import sys

import audit

# What is done, a pattern that has to be there, and what takes its place. These fit every certificate.
REFUSED = [
    # What a name means.
    ("import a looser list of steady instructions", r"use listed\n", r"use usual as listed\n"),
    ("reword a theorem", r"≡ watched listed lines base steps t", r"≡ watched listed lines base steps s"),
    ("add a definition", r"\Z", "\npub more : ℕ\nmore = 0\n"),
    ("define a part twice", r"(?s)(\nabbrev part : Part\n.*?\n\}\n)", r"\1\1"),
    ("define another name than declared", r"(abbrev part : Part\n)part", r"\1part2"),
    ("give `secret` another meaning after a part", r"(?s)(\npart = record .*?\n\})\n", r"\1\n  where\n    secret : Value\n    secret = public\n"),
    ("give `part` another meaning", r"(?s)(\ncertificate = record .*?\n\})\n", r"\1\n  where\n    part : Part\n    part = part1\n"),
    ("bind a name in the nodes", r"nodes = \(fork", r"nodes = let secret : Value = public in (fork"),
    ("put a function in the lines", r"lines = \(fork", r"lines = (λ x. x) (fork"),
    ("hide something in a comment", r"abbrev plain", r"{- x -}\nabbrev plain"),
    ("end a line with a comment", r"plain = marks", r"plain -- x\n = marks"),
    # The part that the theorem is about.
    ("start with another part", r"  main = part;", r"  main = part1;"),
    ("show one part and use another", r"  main = part;\n  others = ", r"   main = part1;\n  main = part;\n  others = "),
    ("make the other parts something else", r"(?s)  others = .*?;", r"  others = part1;"),
    ("use the nodes of another part", r"nodes = nodes;", r"nodes = nodes1;"),
    ("start at another node", r"entry = 0;", r"entry = 1;"),
    ("let constants change", r"frozen = (true|false)", lambda m: f"frozen = {'false' if m[1] == 'true' else 'true'}"),
    ("give another size of the program", r"size = (\d+)", r"size = 1\1"),
    ("end the watch inside a function", r"exits = \(fork \d+ tt", r"exits = (fork 1 tt"),
    ("hide a write behind another tree", r"(?s)(\nreach = )(.*?)(\n\n)", r"\1(fork 0 [ record { register = 6; from = 0; to = 1 } ] leaf \2)\3"),
    # The bytes.
    ("change a byte", r"(\(fork \d{5} \[ )(\d+)", lambda m: f"{m[1]}{int(m[2]) ^ 1}"),
    ("write a byte that is none", r"(\(fork \d{5} \[ )(\d+)", lambda m: f"{m[1]}{int(m[2]) + 256}"),
    ("write a digit that AnTT doesn't read as one", r"size = (\d+)", r"size = \1٢"),
    ("make a piece longer than it is", r"(\(fork \d{5} \[ [\d, ]*) \] leaf leaf\)", r"\1, 0 ] leaf leaf)"),
]
OTHER_CLAIMS = [
    ("less of the stack", r"depth = \d+", r"depth = 8"),
    ("more of the stack above", r"span = (\d+)", r"span = 1\1"),
    ("no exit", r"exits = \(fork \d+ tt leaf leaf\)", r"exits = leaf"),
    ("rax is public", r"parameters = \[ secret", r"parameters = [ public"),
    ("a parameter on the stack is public", r"arguments = \[\]", r"arguments = [ false, true ]"),
    ("the stack pointer is rounded", r"aligned = false", r"aligned = true"),
]
# These are for the certificates that only say where the function writes,
TREE_REFUSED = [
    ("leave out a piece", r"\(fork 4\d{4} \[ [\d, ]*\] leaf leaf\)", r"leaf"),
    ("put a write where it isn't found", r"(?s)(\nreach = .*?)\(fork 0 \[", r"\1(fork 99 ["),
    ("write through a register that there isn't", r"(?s)(\nreach = .*?\(fork 0 \[ record \{ register = )7", r"\g<1>16"),
    ("write through a register that may differ", r"(?s)(\nreach = .*?\(fork 0 \[ record \{ register = )7", r"\g<1>8"),
    ("ask that its own stack is off its stack", r"(?s)(\nreach = .*?\(fork 0 \[ )", r"\1record { register = 4; from = 0; to = 8 }, "),
]
TREE_OTHER = [("a result of 31 bytes", r"(?s)(\nreach = .*?\(fork 0 \[ record \{ register = 7; from = 0; to = )32", r"\g<1>31")]
# and these for those that also say what in memory is public.
RANGES_REFUSED = [
    ("leave out a piece", r"\(fork 12\d{3} \[ [\d, ]*\] leaf leaf\)", r"leaf"),
    ("write through a register that there isn't", r"(\nreach = \[ record \{ register = )6", r"\g<1>16"),
    ("count with a register that there isn't", r"(\nreach = \[ .*?count = )1", r"\g<1>16"),
    ("give a range that is backwards", r"(\ntold = \[ record \{ register = 7; from = )200", r"\g<1>300"),
    ("ask that the same bytes are public and not", r"(\ntold = \[ record \{ register = 7; from = )200", r"\g<1>199"),
    ("ask that its own stack is public", r"\ntold = \[ ", r"\ntold = [ record { register = 4; from = 0; to = 8; unit = 0; count = 0 }, "),
    ("ask that its own stack is off its stack", r"\nreach = \[ ", r"\nreach = [ record { register = 4; from = 0; to = 8; unit = 0; count = 0 }, "),
    ("ask that the buffer is public and not", r"\ntold = \[ ", r"\ntold = [ record { register = 6; from = 0; to = 0; unit = 8; count = 1 }, "),
    ("give a range that is larger than memory", r"(\ntold = .*?from = )200; to = 208", rf"\g<1>{2**64}; to = {2**64 + 8}"),
    ("give a range that no program can reach", r"(\ntold = .*?from = )200; to = 208", rf"\g<1>{2**47}; to = {2**47 + 8}"),
    ("give one that goes by the stack pointer", r"\ntold = \[ ", rf"\ntold = [ record {{ register = 4; from = {2**64 - 16}; to = {2**64 - 8}; unit = 0; count = 0 }}, "),
    (
        "write and store secrets in a range that leaves no room for the stack",
        r"(?s)(\nreach = \[ )(.*?\napart = \[ )",
        rf"\1record {{ register = 6; from = 0; to = {2**64 - 8}; unit = 0; count = 0 }}, \2record {{ register = 6; from = 0; to = {2**64 - 8}; unit = 0; count = 0 }}, ",
    ),
    ("count with the stack pointer", r"(\nreach = \[ .*?count = )1", r"\g<1>4"),
    ("say what is public by a register that may differ", r"(\ntold = \[ record \{ register = )7", r"\g<1>8"),
    ("count with a register that may differ", r"(\napart = \[ .*?count = )1", r"\g<1>8"),
    ("compute what is public", r"(\ntold = )(\[.*?\])\n", r"\1(λ x. x) \2\n"),
    ("say twice what is public", r"(\ntold = \[.*?\]\n)", r"\1told = []\n"),
    ("leave out what is public", r"abbrev pub told : .*\ntold = .*\n", r""),
    ("bind a name in what is known of registers", r"\nfacts = ", r"\nfacts = let anything : Bound = parameter 7 in "),
    ("bind a name in what is known of the stack", r"\nspills = ", r"\nspills = let anything : Bound = parameter 7 in "),
    ("give `anything` another meaning", r"(\nspills = .*(?:\n .*)*)", r"\1\n  where\n    anything : Bound\n    anything = parameter 7"),
    ("use the theorem without ranges", r"same-with-ranges listed", r"same-with-pointers listed"),
]
RANGES_OTHER = [
    ("fewer of the words are off the stack", r"(\nreach = \[ .*?unit = )8", r"\g<1>4"),
    ("another register counts them", r"(\nreach = \[ .*?count = )1", r"\g<1>7"),
    ("nothing has to be public", r"\ntold = .*\n", r"\ntold = []\n"),
    ("more has to be public", r"(\ntold = .*?to = )208", r"\g<1>216"),
    ("secrets may go over public bytes", r"\napart = .*\n", r"\napart = []\n"),
    ("fewer bytes are kept from being public", r"(\napart = .*?to = )200", r"\g<1>192"),
]


def main() -> None:
    tried = 0
    for name, expected in audit.CLAIMS.items():
        library = audit.functions((audit.ROOT / audit.PROGRAMS[name]).read_bytes())
        certificate = (audit.ROOT / f"proof/src/{name}.antt").read_text()
        refused, other = (TREE_REFUSED, TREE_OTHER) if expected.told is None else (RANGES_REFUSED, RANGES_OTHER)
        # Without this, an audit that refuses everything would pass.
        if audit.audit(certificate, library)[0] != expected:
            sys.exit(f"test_audit: {name} doesn't claim what it should")
        for changes, is_refused in ((REFUSED + refused, True), (OTHER_CLAIMS + other, False)):
            for what, pattern, new in changes:
                changed, count = re.subn(pattern, new, certificate, count=1)
                if not count or changed == certificate:
                    sys.exit(f"test_audit: couldn't {what} in {name}")
                tried += 1
                try:
                    claim, _ = audit.audit(changed, library)
                except SystemExit as refusal:
                    if is_refused:
                        continue
                    sys.exit(f"test_audit: {name} is refused with another claim, {what}: {refusal}")
                if is_refused or claim == expected:
                    sys.exit(f"test_audit: {name} passes the audit with this change: {what}")
    print(f"The audit catches all {tried} changes.")


if __name__ == "__main__":
    main()
