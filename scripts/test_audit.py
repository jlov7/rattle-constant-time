#!/usr/bin/env python3
"""Checks that scripts/audit.py can't be fooled in the ways that have been thought of so far.

AnTT never sees the program, and doesn't know what a certificate ought to claim, so the audit has to be right about both. Each
change here is made to both certificates. The audit has to refuse it, or say that something else is claimed.

usage: scripts/test_audit.py
"""
import re
import sys

import audit

# What is done, a pattern that has to be there, and what takes its place.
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
    ("let constants change", r"frozen = true", r"frozen = false"),
    ("give another size of the program", r"size = 82612", r"size = 82611"),
    ("end the watch inside a function", r"fork 46320 tt", r"fork 46321 tt"),
    ("hide a write behind another tree", r"(?s)(\nreach = )(.*?)(\n\n)", r"\1(fork 0 [ record { register = 6; from = 0; to = 1 } ] leaf \2)\3"),
    ("put a write where it isn't found", r"(?s)(\nreach = .*?)\(fork 0 \[", r"\1(fork 99 ["),
    # The bytes.
    ("change a byte", r"(\(fork 455(?:04|68) \[ )72", r"\g<1>73"),
    ("write a byte that is none", r"(\(fork 455(?:04|68) \[ )72", r"\g<1>328"),
    ("leave out a piece", r"\(fork 4\d{4} \[ [\d, ]*\] leaf leaf\)", r"leaf"),
    ("write a digit that AnTT doesn't read as one", r"size = 82612", r"size = 8261٢"),
    ("write through a register that there isn't", r"(?s)(\nreach = .*?\(fork 0 \[ record \{ register = )7", r"\g<1>16"),
    ("make a piece longer than it is", r"(\(fork 4\d{4} \[ [\d, ]*) \] leaf leaf\)", r"\1, 0 ] leaf leaf)"),
]
OTHER_CLAIMS = [
    ("less of the stack", r"depth = 14", r"depth = 13"),
    ("more of the stack above", r"span = 14", r"span = 15"),
    ("a result of 31 bytes", r"(?s)(\nreach = .*?\(fork 0 \[ record \{ register = 7; from = 0; to = )32", r"\g<1>31"),
    ("no exit", r"exits = \(fork 46320 tt leaf leaf\)", r"exits = leaf"),
    ("rax is public", r"parameters = \[ secret", r"parameters = [ public"),
    ("a parameter on the stack is public", r"arguments = \[\]", r"arguments = [ false, true ]"),
    ("the stack pointer is rounded", r"aligned = false", r"aligned = true"),
]


def main() -> None:
    library = audit.functions((audit.ROOT / "x25519/library.elf").read_bytes())
    for name, expected in audit.CLAIMS.items():
        certificate = (audit.ROOT / f"proof/src/{name}.antt").read_text()
        # Without this, an audit that refuses everything would pass.
        if audit.audit(certificate, library)[0] != expected:
            sys.exit(f"test_audit: {name} doesn't claim what it should")
        for changes, is_refused in ((REFUSED, True), (OTHER_CLAIMS, False)):
            for what, pattern, new in changes:
                changed, count = re.subn(pattern, new, certificate, count=1)
                if not count or changed == certificate:
                    sys.exit(f"test_audit: couldn't {what} in {name}")
                try:
                    claim, _ = audit.audit(changed, library)
                except SystemExit as refusal:
                    if is_refused:
                        continue
                    sys.exit(f"test_audit: {name} is refused with another claim, {what}: {refusal}")
                if is_refused or claim == expected:
                    sys.exit(f"test_audit: {name} passes the audit with this change: {what}")
    print(f"The audit catches all {len(audit.CLAIMS) * (len(REFUSED) + len(OTHER_CLAIMS))} changes.")


if __name__ == "__main__":
    main()
