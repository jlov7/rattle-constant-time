#!/usr/bin/env python3
"""Checks that scripts/audit.py can't be fooled in the ways that have been thought of so far.

AnTT never sees the program, and doesn't know what a certificate ought to claim, so the audit has to be right about both. Each
change here is made to every certificate that has what it changes. The audit has to refuse it, or say that something else is claimed.

usage: scripts/test_audit.py
"""
import re
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

import audit

def rounded(layout: re.Match[str]) -> str:
    """Another answer to whether the stack pointer is rounded, with the stack where a caller may have it."""
    more = (8 - int(layout[1])) % 64
    other = "false" if layout[4] == "true" else "true"
    return f"depth = {int(layout[1]) + more}; span = {int(layout[2]) + more}{layout[3]}{other}"


# What is done, a pattern that has to be there, and what takes its place. These fit every certificate.
REFUSED = [
    ("let the watch end where it begins", r"(?s)(\n  (?:entry|start) = )(\d+)(;.*?exits = )[^;\n]*", r"\1\2\3(fork \2 tt leaf leaf)"),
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
    ("take away the node at an instruction", r"\(fork 0 \(node \d+ ", r"(fork 0 (node 1 "),
    # The bytes.
    ("change a byte", r"(\(fork \d{5} \[ )(\d+)", lambda m: f"{m[1]}{int(m[2]) ^ 1}"),
    ("write a byte that is none", r"(\(fork \d{5} \[ )(\d+)", lambda m: f"{m[1]}{int(m[2]) + 256}"),
    ("write a digit that AnTT doesn't read as one", r"size = (\d+)", r"size = \1٢"),
    ("make a piece longer than it is", r"(\(fork \d{5} \[ [\d, ]*) \] leaf leaf\)", r"\1, 0 ] leaf leaf)"),
]
OTHER_CLAIMS = [
    ("another depth of stack", r"depth = (\d+)(;\s+)span = (\d+)", lambda m: f"depth = {int(m[1]) + 16}{m[2]}span = {int(m[3]) + 16}"),
    ("more of the stack above", r"span = (\d+)", r"span = 1\1"),
    ("no exit", r"exits = \(fork \d+ tt leaf leaf\)", r"exits = leaf"),
    ("rax is public", r"parameters = \[ secret", r"parameters = [ public"),
    ("a parameter on the stack is public", r"arguments = \[\]", r"arguments = [ false, true ]"),
    ("something else about how the stack pointer is rounded", r"depth = (\d+); span = (\d+)(; .*?aligned = )(true|false)", rounded),
]
# These are for the certificates that only say where the function writes,
TREE_REFUSED = [
    ("leave out a piece", r"\(fork 4\d{4} \[ [\d, ]*\] leaf leaf\)", r"leaf"),
    ("put a write where it isn't found", r"(?s)(\nreach = .*?)\(fork 0 \[", r"\1(fork 99 ["),
    ("write through a register that there isn't", r"(?s)(\nreach = .*?\(fork 0 \[ record \{ register = )\d", r"\g<1>16"),
    ("write through a register that may differ", r"(?s)(\nreach = .*?\(fork 0 \[ record \{ register = )\d", r"\g<1>10"),
    ("ask that its own stack is off its stack", r"(?s)(\nreach = .*?\(fork 0 \[ )", r"\1record { register = 4; from = 0; to = 8 }, "),
]
TREE_OTHER = [("a result of 31 bytes", r"(?s)(\nreach = .*?\(fork 0 \[ record \{ register = \d; from = 0; to = )\d+", r"\g<1>31")]
# and these for those that also say what in memory is public.
RANGES_REFUSED = [
    ("leave out a piece", r"\(fork 12\d{3} \[ [\d, ]*\] leaf leaf\)", r"leaf"),
    ("write through a register that there isn't", r"(\nreach = \[ record \{ register = )6", r"\g<1>16"),
    ("count with a register that there isn't", r"(\nreach = \[ .*?count = )1", r"\g<1>16"),
    ("count with an address that Rattle keeps", r"(\nreach = \[ .*?count = )1", r"\g<1>14"),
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
    (
        "count with the stack pointer, and say that it is the same in both calls",
        r"(?s)(parameters = \[ (?:\w+, ){4})secret(.*?\ntold = \[ )(.*?\napart = \[ )",
        r"\1public\2record { register = 4; from = 8; to = 8; unit = 1; count = 4 }, "
        r"\3record { register = 4; from = 16; to = 17; unit = 0; count = 0 }, ",
    ),
    (
        "count with a pointer",
        r"(?s)(\ntold = \[ )(.*?\napart = \[ )",
        r"\1record { register = 7; from = 208; to = 208; unit = 1; count = 7 }, "
        r"\2record { register = 7; from = 209; to = 210; unit = 0; count = 0 }, ",
    ),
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
    ("nothing has to be public", r"\ntold = .*\n", r"\ntold = []\n"),
    ("more has to be public", r"(\ntold = .*?to = )208", r"\g<1>216"),
    ("secrets may go over public bytes", r"\napart = .*\n", r"\napart = []\n"),
    ("fewer bytes are kept from being public", r"(\napart = .*?to = )200", r"\g<1>192"),
    (
        "there is a rule",
        r"\nrule = none\n",
        r"\nrule = some (record { register = 7; place = 204; limit = some 200; step = Scale.X8; most = 200; asked = none; rounded = false })\n",
    ),
]
# This is one that a caller can meet for a function that only reads the buffer.
MESSAGE = "ask that the buffer is public and not"
# These are for a certificate with a rule about a number in memory.
RULE = r"(?s)(\nrule = .*?"
RULE_REFUSED = [
    ("find the number by a register that there isn't", RULE + r"register = )\d+", r"\g<1>16"),
    ("find the number by a register that may differ", RULE + r"register = )\d+", r"\g<1>8"),
    ("ask for a number below 0", RULE + r"most = )\d+", r"\g<1>0"),
    ("ask for a limit below the step", RULE + r"step = Scale\.X)\d; most = \d+", r"\g<1>8; most = 4"),
    ("ask for more than four bytes can hold", RULE + r"most = )\d+", rf"\g<1>{2**32}"),
    ("find the number where nothing is public", RULE + r"place = )\d+", r"\g<1>196"),
    ("let the number be its own limit", RULE + r"place = )(\d+); limit = (?:none|some \d+)", r"\g<1>\2; limit = some \2"),
    ("raise it by a step that there isn't", RULE + r"step = Scale\.X)\d", r"\g<1>3"),
    ("ask for room by a register that there isn't", RULE + r"asked = )(?:none|some \d+)", r"\g<1>some 16"),
    ("ask for room by a register that may differ", RULE + r"asked = )(?:none|some \d+)", r"\g<1>some 8"),
    ("ask for as much room as an address says", RULE + r"asked = )(?:none|some \d+)", r"\g<1>some 7"),
    ("ask for as much room as an address that Rattle keeps says", RULE + r"asked = )(?:none|some \d+)", r"\g<1>some 15"),
    ("ask for as much room as the stack pointer says", RULE + r"asked = )(?:none|some \d+)", r"\g<1>some 4"),
    ("leave out how much room there has to be", RULE + r"); asked = (?:none|some \d+)", r"\1"),
    ("ask for a multiple of 8 below 8", RULE + r"most = )\d+; asked = (\w+(?: \d+)?); rounded = \w+", r"\g<1>4; asked = \2; rounded = true"),
    ("leave out whether the limit is a multiple of 8", RULE + r"); rounded = \w+", r"\1"),
    ("leave out the rule", r"abbrev pub rule : .*\nrule = .*\n", r""),
    ("say the rule twice", r"(abbrev pub rule : .*\n)(rule = .*\n)", r"\1\2\1\2"),
    ("compute the rule", r"(\nrule = )(.*)\n", r"\1(λ x. x) (\2)\n"),
    ("bind a name in what is known of how much is left", r"\nrests = ", r"\nrests = let anything : Bound = parameter 7 in "),
    ("hide the rule from the statement", r"    → KeepsTo .*\n", r""),
    ("bind a name in what is known of the number", r"\ncounts = ", r"\ncounts = let unclear : Over = over Scale.X1 0 in "),
    ("give `unclear` another meaning", r"(\ncounts = .*(?:\n .*)*)", r"\1\n  where\n    unclear : Over\n    unclear = over Scale.X1 0"),
]
RULE_OTHER = [
    ("a higher limit", RULE + r"most = )200", r"\g<1>208"),
    ("another step", RULE + r"step = Scale\.X)\d", r"\g<1>2"),
    ("something else about multiples of 8", RULE + r"rounded = )(true|false)", lambda m: m[1] + ("false" if m[2] == "true" else "true")),
    ("no rule", r"\nrule = .*\n", r"\nrule = none\n"),
    ("secrets may go over public bytes", r"\napart = .*\n", r"\napart = []\n"),
]
# These are for a function that keeps a state in its own part of the stack.
STATE_REFUSED = [
    ("leave out a piece", r"\(fork 12\d{3} \[ [\d, ]*\] leaf leaf\)", r"leaf"),
    ("write through a register that there isn't", r"(\nreach = \[ record \{ register = )2", r"\g<1>16"),
    ("write through a register that may differ", r"(\nreach = \[ record \{ register = )2", r"\g<1>8"),
    ("give a range that is backwards", r"(\nreach = \[ .*?from = )0", r"\g<1>32"),
    ("give a range that no program can reach", r"(\nreach = \[ .*?from = )0; to = 32", rf"\g<1>{2**47}; to = {2**47 + 32}"),
    ("ask that its own stack is off its stack", r"\nreach = \[ ", r"\nreach = [ record { register = 4; from = 0; to = 8; unit = 0; count = 0 }, "),
    ("compute what it writes", r"(\nreach = )(\[.*?\])\n", r"\1(λ x. x) \2\n"),
    ("say twice what it writes", r"(abbrev pub reach : .*\n)(reach = .*\n)", r"\1\2\1\2"),
    ("leave out what it writes", r"abbrev pub reach : .*\nreach = .*\n", r""),
    ("leave out what is known exactly", r"(?s)abbrev pub exacts : .*?\n\n", r"\n"),
    ("bind a name in what is known exactly", r"\nexacts = ", r"\nexacts = let byte : ℕ → ℕ → Byte = byte in "),
    ("give `byte` another meaning", r"(\nexacts = .*(?:\n .*)*)", r"\1\n  where\n    byte : ℕ → ℕ → Byte\n    byte place _ = record { place = place; is = 0 }"),
    ("put the state elsewhere on the stack", r"(\nhome_of_state = record \{ at = )592", r"\g<1>600"),
    ("count what is left by another register", r"\nlong = 6\n", r"\nlong = 7\n"),
    ("say that a store in the state is off the stack", r"in_state = marks \(some \(stretch 592 792\)\)", r"in_state = marks (some (stretch 0 0))"),
    ("hide what is asked of the result", r"    → Every \(λ a\. ¬ Shared a\) s\.core\.gpr reach\n", r""),
    ("use the theorem on ranges", r"same-inside listed", r"same-with-ranges listed"),
    ("leave the return address out of its part of the stack", r"span = 832", r"span = 824"),
    ("say another length that isn't used", r"(\nabbrev pub reach : )", r"\nabbrev pub long : Option ℕ\nlong = some 7\n\1"),
    ("say what else is public", r"(\nabbrev pub reach : )", r"\nabbrev pub told : List Span\ntold = []\n\1"),
]
STATE_OTHER = [
    ("a result of 31 bytes", r"(\nreach = \[ .*?to = )32", r"\g<1>31"),
    ("a result at another register", r"(\nreach = \[ record \{ register = )2", r"\g<1>7"),
    ("nothing is written", r"\nreach = .*\n", r"\nreach = []\n"),
    ("the length may differ", r"(parameters = \[ (?:\w+, ){6})public", r"\1secret"),
    ("the message's address may differ", r"(parameters = \[ (?:\w+, ){7})public", r"\1secret"),
]

# These are for one that also calls functions with parts of their own.
ACROSS_REFUSED = [
    *TREE_REFUSED,
    ("say that a register that there isn't has the signature", r"(\nsignature = \[ record \{ register = )9", r"\g<1>16"),
    ("say that a register that may differ has the signature", r"(\nsignature = \[ record \{ register = )9", r"\g<1>10"),
    ("give a signature that is backwards", r"(\nsignature = \[ .*?from = )0", r"\g<1>114"),
    ("give a signature that no program can reach", r"(\nsignature = \[ .*?from = )0; to = 114", rf"\g<1>{2**47}; to = {2**47 + 114}"),
    ("say twice what the signature is", r"(abbrev pub signature : .*\n)(signature = .*\n)", r"\1\2\1\2"),
    ("leave out the signature", r"abbrev pub signature : .*\nsignature = .*\n", r""),
    ("compute the signature", r"(\nsignature = )(\[.*?\])\n", r"\1(λ x. x) \2\n"),
    ("leave out which length is followed", r"(?s)abbrev pub lengths : .*?\n\n", r"\n"),
    ("bind a name in which length is followed", r"\nlengths = ", r"\nlengths = let leaf : Tree ℕ = leaf in "),
    ("bind a name in where the state is", r"\nplace_of_state = ", r"\nplace_of_state = let gone : Standing = gone in "),
    ("give `gone` another meaning", r"(\nplace_of_state = .*)", r"\1\n  where\n    gone : Standing\n    gone = rest0"),
    ("give a shared fact another meaning", r"(\nfact1 = .*)", r"\1\n  where\n    anything : Bound\n    anything = parameter 7"),
    ("define a shared fact twice", r"(\nabbrev fact1 : Facts\nfact1 = .*\n)", r"\1\1"),
    ("hide what is asked of the signature", r"    → Every \(λ a\. ¬ Shared a\) s\.core\.gpr signature\n", r""),
    ("use the theorem on a state alone", r"same-across listed", r"same-inside listed"),
    ("say what else is public", r"(\nabbrev pub signature : )", r"\nabbrev pub told : List Span\ntold = []\n\1"),
]
ACROSS_OTHER = [
    *TREE_OTHER,
    ("a signature of 113 bytes", r"(\nsignature = \[ .*?to = )114", r"\g<1>113"),
    ("a signature at another register", r"(\nsignature = \[ record \{ register = )9", r"\g<1>7"),
    ("the signature may be public", r"\nsignature = .*\n", r"\nsignature = []\n"),
    ("the message's length may differ", r"(parameters = \[ (?:\w+, ){2})public", r"\1secret"),
    ("the context's length may differ", r"(parameters = \[ (?:\w+, ){8})public", r"\1secret"),
]

# These are for one where the caller says what a few public bytes are. Its nodes are worked out, so some of what is changed above isn't there.
NOT_THERE = {
    "import a looser list of steady instructions",
    "take away the node at an instruction",
    "reword a theorem",
    "bind a name in the nodes",
    "hide something in a comment",
    "end a line with a comment",
    "use the nodes of another part",
}
NUMBERS_REFUSED = [
    *TREE_REFUSED,
    ("import a looser list of steady instructions", r"use bitwise, bitwise-is-careful\n", r"use bitwise-is-careful\nfrom Timing.Steady use usual as bitwise\n"),
    ("reword a theorem", r"≡ watched bitwise lines base steps t", r"≡ watched bitwise lines base steps s"),
    ("bind a name in the stages", r"\nstages = ", r"\nstages = let secret : Value = public in "),
    ("give `secret` another meaning after the stages", r"(\nstages = .*(?:\n .*)*)", r"\1\n  where\n    secret : Value\n    secret = public"),
    ("hide something in a comment", r"abbrev stage ", r"{- x -}\nabbrev stage "),
    ("end a line with a comment", r"r n = record", r"r n -- x\n = record"),
    ("use other nodes", r"nodes = run;", r"nodes = leaf;"),
    ("work out the nodes in another way", r"run = unrolled bitwise lines", r"run = unrolled (λ _. true) lines"),
    ("use another layout", r"  layout = layout;", r"  layout = record layout { frozen = true };"),
    ("leave out the layout", r"abbrev pub layout : .*\nlayout = .*\n", r""),
    ("compute the layout", r"\nlayout = (.*)\n", r"\nlayout = (λ x. x) (\1)\n"),
    ("leave out which flags are settled", r"(?s)abbrev pub seen : .*?\n\n", r"\n"),
    ("ask for a byte that isn't said to be public", r"(\ngiven = \[ record \{ through = 7; place = )1;", r"\g<1>0;"),
    ("ask for a byte by a register that there isn't", r"(\ngiven = \[ record \{ through = )7", r"\g<1>16"),
    ("ask for a byte by another register", r"(\ngiven = \[ record \{ through = )7", r"\g<1>6"),
    ("ask for a byte at an address that Rattle keeps", r"(?s)(\ngiven = \[ )(.*?)(\ntold = \(fork 0 \[ )", r"\1record { through = 15; place = 0; is = 7 }, \2\3record { register = 15; from = 0; to = 1 }, "),
    (
        "give ranges that don't fit into memory together",
        r"(?s)(\ntold = \(fork 0 \[ )(.*?\napart = \(fork 0 \[ record \{ register = \d+; from = 0; to = )32",
        r"\1record { register = 7; from = 0; to = 140737488355328 }, \g<2>140737488355328",
    ),
    ("leave out that the proof goes over it all", r"pub followed : .*\n.*\nfollowed = refl\n\n", r""),
    ("ask for a byte above 255", r"(\ngiven = \[ record \{ through = 7; place = 1; is = )3", r"\g<1>259"),
    ("ask that a byte is two things", r"\ngiven = \[ ", r"\ngiven = [ record { through = 7; place = 1; is = 4 }, "),
    ("compute what the caller says", r"(\ngiven = )(\[.*?\])\n", r"\1(λ x. x) \2\n"),
    ("say twice what the caller says", r"(abbrev pub given : .*\n)(given = .*\n)", r"\1\2\1\2"),
    ("leave out what the caller says", r"abbrev pub given : .*\ngiven = .*\n", r""),
    ("hide what the caller has to see to from the statement", r"    → Are-given s\.core\.gpr given s\.core\.mem\n", r""),
    ("hide what is asked of the result", r"    → Beside Shared s\.core\.gpr \(reached_by apart 0\)\n", r""),
    ("ask that the same bytes are public and not", r"(\napart = \(fork 0 \[ )", r"\1record { register = 7; from = 5; to = 6 }, "),
    ("ask that its own stack is public", r"(\ntold = \(fork 0 \[ )", r"\1record { register = 4; from = 0; to = 8 }, "),
    ("hide what is public behind another tree", r"(\ntold = )(.*)\n", r"\1(fork 1 [ record { register = 7; from = 0; to = 1 } ] \2 leaf)\n"),
    ("ask for a number that no register holds", r"(parameters = .*?number )1088", rf"\g<1>{2**64}"),
    ("ask that an address is a number", r"(parameters = \[ .*?)public", r"\1number 5"),
    ("use the theorem without the bytes", r"same-with-numbers bitwise", r"same-with-pointers bitwise"),
    ("say what else is asked", r"(\nabbrev pub given : )", r"\nabbrev pub rule : Option Rule\nrule = none\n\1"),
]
NUMBERS_OTHER = [
    *TREE_OTHER,
    ("a key of another size", r"(\ngiven = \[ record \{ through = 7; place = 1; is = )3", r"\g<1>4"),
    ("another length of the ciphertext", r"(parameters = .*?number )1088", r"\g<1>1568"),
    ("any length of the ciphertext", r"(parameters = .*?)number 1088", r"\1public"),
    ("more has to be public", r"(\ntold = .*?to = )6", r"\g<1>7"),
    ("the result may be public", r"\napart = .*\n", r"\napart = leaf\n"),
]

# And these for one that also copies such numbers. The caller says no bytes of what is public here, but does of its stack.
COPIES_NOT_THERE = {
    "ask for a byte that isn't said to be public",
    "ask for a byte by a register that there isn't",
    "ask for a byte by another register",
    "ask for a byte at an address that Rattle keeps",
    "ask for a byte above 255",
    "ask that a byte is two things",
    "ask for a number that no register holds",
    "ask that an address is a number",
    "work out the nodes in another way",
    "use the theorem without the bytes",
}
# What the caller leaves on the stack is counted from the bottom, so another depth would ask for something that isn't the caller's.
COPIES_NO_OTHER = {
    "another depth of stack",
    "a parameter on the stack is public",
    "a key of another size",
    "another length of the ciphertext",
    "any length of the ciphertext",
    "more has to be public",
}
LAST = r"(\nbegins = \[ .*byte )(\d+) 0 \]"
COPIES_REFUSED = [
    *(change for change in NUMBERS_REFUSED if change[0] not in COPIES_NOT_THERE),
    ("ask that the same bytes are public and not", r"(\napart = \(fork 0 \[ )", r"\1record { register = 6; from = 5; to = 6 }, "),
    ("ask for a number that no register holds", r"(parameters = .*?number )(?:1184|1568)\b", rf"\g<1>{2**64}"),
    ("ask that the key's address is a number", r"(parameters = \[ (?:\w+(?: \d+)?, ){6})public", r"\1number 5"),
    ("work out the nodes in another way", r"grown = carried_on bitwise lines", r"grown = carried_on (λ _. true) lines"),
    ("use other copies", r"grown\.copies no_copy table", r"leaf no_copy table"),
    ("use the theorem without the copies", r"same-with-copies bitwise", r"same-with-numbers bitwise"),
    ("hide that memory has to hold bytes", r"    → Small s\.core\.mem\n", r""),
    ("hide what the caller has to leave on the stack", r"    → Bytes-are low begins s\.core\.mem\n", r""),
    ("hide that the table has to be public", r"    → Tabled base Shared table\n", r""),
    ("leave out what the caller leaves on the stack", r"abbrev pub begins : .*\nbegins = .*\n", r""),
    ("leave out the table", r"abbrev pub table : .*\ntable = .*\n", r""),
    ("compute the table", r"\ntable = (.*)\n", r"\ntable = (λ x. x) (\1)\n"),
    ("compute what is on the stack", r"\nbegins = (.*)\n", r"\nbegins = (λ x. x) \1\n"),
    ("ask for another return address", LAST, lambda m: f"{m[1]}{int(m[2]) - 8} 0 ]"),
    ("ask for what is below the parameters", LAST, lambda m: f"{m[1]}{int(m[2]) - 16} 0 ]"),
    ("ask for what is above its part of the stack", LAST, lambda m: f"{m[1]}{int(m[2]) + 1} 0 ]"),
    ("ask that a byte on the stack is two things", LAST, lambda m: f"{m[1]}{int(m[2]) - 1} 1 ]"),
    ("ask for a byte above 255 on the stack", LAST, r"\1\2 256 ]"),
    ("give a table of nothing", r"(\ntable = .*?length = )192", r"\g<1>0"),
    (
        "leave no room for the table",
        r"(?s)\ntold = .*?\n\n(.*?\napart = .*?register = 9; from = 0; to = )(?:1088|1568)\b",
        rf"\ntold = leaf\n\n\g<1>{2**47 - 42264 - 32}",
    ),
    ("put the table outside the program", r"(\ntable = record \{ place = )", r"\g<1>99"),
    ("give a part of a list another type", r"\nabbrev s1 : List Value\n", r"\nabbrev s1 : List Node\n"),
    ("define a part of a list twice", r"(\nabbrev s1 : .*\ns1 = .*)", r"\1\1"),
    ("give a name of the theorem to data", r"\nabbrev c1 : Copy\nc1 = ", r"\nabbrev no_copy : Copy\nno_copy = "),
    ("give `less_than` another meaning", r"\nabbrev c1 : Copy\n", r"\nabbrev less_than : ℕ → Bound\nless_than _ = anything\n\nabbrev c1 : Copy\n"),
]
COPIES_OTHER = [
    *(change for change in NUMBERS_OTHER if change[0] not in COPIES_NO_OTHER),
    ("less has to be public", r"(\ntold = .*?to = )(1184|1568)\b", lambda m: f"{m[1]}{int(m[2]) - 1}"),
    ("a key of another length", r"(parameters = .*?number )(1184|1568)\b", lambda m: f"{m[1]}{1184 + 1568 - int(m[2])}"),
    ("a number where the random bytes' address is", r"(parameters = \[ \w+, )public", r"\1number 5"),
    ("another table", r"(\ntable = .*?length = )192", r"\g<1>184"),
    ("room for another length", r"(\nbegins = \[ byte \d+ )(?:64|32)\b", r"\g<1>65"),
    ("nothing about the room", r"\nbegins = .*\n", r"\nbegins = []\n"),
    ("the parameter on the stack may differ", r"arguments = \[ true \]", r"arguments = [ false ]"),
]

# And these for one that also has a few branches where two calls may part. Its caller says no numbers, and leaves nothing on the stack.
PARTING_NOT_THERE = {
    "ask for a number that no register holds",
    "ask that the key's address is a number",
    "ask that the same bytes are public and not",
    "give ranges that don't fit into memory together",
    "use the theorem without the copies",
    "ask for another return address",
    "ask for what is below the parameters",
    "ask for what is above its part of the stack",
    "ask that a byte on the stack is two things",
    "ask for a byte above 255 on the stack",
    "leave no room for the table",
    "give a name of the theorem to data",
    "give `less_than` another meaning",
}


def number_for(where: str) -> tuple[str, Callable[[re.Match[str]], str]]:
    """A change by which the first register that `where` lists holds a number, though it is an address."""

    def change(match: re.Match[str]) -> str:
        parameters = match[3].split(", ")
        parameters[int(match[2])] = "number 5"
        return match[1] + ", ".join(parameters)

    return rf"(?s)(\n{where} = \(fork 0 \[ record \{{ register = (\d+);.*?parameters = \[ )([^\]]*)", change


PARTING_REFUSED = [
    *(change for change in COPIES_REFUSED if change[0] not in PARTING_NOT_THERE),
    (
        "ask that the same bytes are public and not",
        r"(?s)(\ntold = .*?register = (\d+); from = (\d+);.*?\napart = \(fork 0 \[ )",
        lambda m: f"{m[1]}record {{ register = {m[2]}; from = {m[3]}; to = {int(m[3]) + 1} }}, ",
    ),
    ("ask for a number that no register holds", r"parameters = \[ secret", rf"parameters = [ number {2**64}"),
    ("ask that the address of what is public is a number", *number_for("told")),
    ("ask for a number on the stack that isn't the caller's", r"(?s)\nbegins = \[\](.*?layout = record \{ depth = \d+; span = )(\d+)", r"\nbegins = [ byte \2 1 ]\1\2"),
    ("ask for another return address", r"(?s)\nbegins = \[\](.*?layout = record \{ depth = )(\d+)", r"\nbegins = [ byte \2 1 ]\1\2"),
    ("leave no room for the table", r"(?s)\ntold = .*?\n\n(.*?\napart = .*?from = 0; to = )\d+", rf"\ntold = leaf\n\n\g<1>{2**47 - 60000}"),
    ("give a name of the theorem to data", r"\nabbrev s1 : List Value\ns1 = ", r"\nabbrev no_copy : List Value\nno_copy = "),
    ("give `less_than` another meaning", r"\nabbrev s1 : ", r"\nabbrev less_than : ℕ → Bound\nless_than _ = anything\n\nabbrev s1 : "),
    ("leave out where two calls may part", r"abbrev pub partings : .*\npartings = .*\n", r""),
    ("say twice where two calls may part", r"(\nabbrev pub partings : .*\npartings = .*\n)", r"\1\1"),
    ("compute where two calls may part", r"\npartings = (.*)\n", r"\npartings = (λ x. x) \1\n"),
    ("part where no instruction starts", r"(\npartings = \[ )(\d+)", lambda m: f"{m[1]}{int(m[2]) + 1}"),
    ("part at an instruction that isn't a branch", r"(\npartings = \[ )\d+", r"\g<1>17072"),
    ("part outside the program", r"(\npartings = \[ (?:\d+, )*)\d+ \]", r"\g<1>99999999 ]"),
    ("name no branch", r"\npartings = .*", r"\npartings = []"),
    ("name a branch twice", r"(\npartings = \[ (?:\d+, )*)(\d+) \]", r"\1\2, \2 ]"),
    ("compute the single bytes that are the same", r"\nsingles = ", r"\nsingles = (λ x. x) "),
    ("hide that two calls may part from the certificate's test", r"places = partings;", r"places = [];"),
    ("hide that two calls may part from the statement", r"\n      ⊎ \(\(p : Part-ways lines base partings steps s t\).*\n", r"\n"),
    ("say that they look the same after they part", r"(p\.at_step s ≡ watched bitwise lines base )p\.at_step t", r"\1steps t"),
    ("let them part anywhere in the statement", r"Part-ways lines base partings steps", r"Part-ways lines base p.at_step steps"),
    ("use the theorem without the branch", r"same-or-parted bitwise", r"same-with-copies bitwise"),
    ("mark no branch", r"\(may_part_at partings grown\.nodes\)", r"grown.nodes"),
    ("leave out that the other call's memory holds bytes, too", r"\n    → Small t\.core\.mem", r""),
]
PARTING_NO_OTHER = {"a key of another length", "a number where the random bytes' address is", "room for another length", "nothing about the room", "the parameter on the stack may differ", "less has to be public"}
PARTING_OTHER = [
    *(change for change in COPIES_OTHER if change[0] not in PARTING_NO_OTHER),
    ("less has to be public", r"(\ntold = .*?to = )(\d+)", lambda m: f"{m[1]}{int(m[2]) - 1}"),
    ("another branch", r"(\npartings = \[ (?:\d+, )*)(77801|79526|43308)", lambda m: m[1] + {"77801": "77815", "79526": "79532", "43308": "43217"}[m[2]]),
]

# And these for one where they may part at one load, and that no call comes to twice. Nothing that its caller passes is public in memory.
ONCE_NOT_THERE = {
    "ask that its own stack is public",
    "ask that the same bytes are public and not",
    "ask that the address of what is public is a number",
    "leave out where two calls may part",
    "say twice where two calls may part",
    "compute where two calls may part",
    "part where no instruction starts",
    "part at an instruction that isn't a branch",
    "part outside the program",
    "name no branch",
    "name a branch twice",
    "compute the single bytes that are the same",
    "hide that two calls may part from the certificate's test",
    "hide that two calls may part from the statement",
    "let them part anywhere in the statement",
    "mark no branch",
    "leave out that the other call's memory holds bytes, too",
}
ONCE_REFUSED = [
    *(change for change in PARTING_REFUSED if change[0] not in ONCE_NOT_THERE),
    ("leave out where two calls may part", r"abbrev pub parting : .*\nparting = .*\n", r""),
    ("say twice where two calls may part", r"(\nabbrev pub parting : .*\nparting = .*\n)", r"\1\1"),
    ("compute where two calls may part", r"\nparting = (.*)\n", r"\nparting = (λ x. x) \1\n"),
    ("part where no instruction starts", r"(\nparting = )\d+", r"\g<1>26490"),
    ("part at an instruction that isn't such a load", r"(\nparting = )\d+", r"\g<1>26498"),
    ("part outside the program", r"(\nparting = )\d+", r"\g<1>99999999"),
    ("part at a second place", r"(\nthe_place = parting ∷ )\[\]", r"\g<1>there ∷ []"),
    ("say that it may part at a branch, too", r"\nabbrev pub parting : ", r"\nabbrev pub partings : List ℕ\npartings = [ 26489 ]\n\nabbrev pub parting : "),
    ("hide that two calls may part from the certificate's test", r"\nextra = parting_at the_place\n", r"\nextra = parting_at []\n"),
    ("hide that two calls may part from the statement", r"\n      ⊎ \(\(p : Part-ways lines base the_place steps s t\).*\n", r"\n"),
    ("say that they look the same after they part", r"(p\.at_step s ≡ watched bitwise lines base )p\.at_step t", r"\1steps t"),
    ("mark no load", r"\nrun = may_part_at the_place grown\.nodes\n", r"\nrun = grown.nodes\n"),
    ("ask that the second call is the first", r"(\(\(u : State\) → Same-but at_parting low certificate\.main\.layout Shared )other u", r"\1one u"),
    ("ask that the same bytes are public and not", r"\ntold = leaf\n", r"\ntold = (fork 0 [ record { register = 2; from = 0; to = 8 } ] leaf leaf)\n"),
    ("ask that its own stack is public", r"\ntold = leaf\n", r"\ntold = (fork 0 [ record { register = 4; from = 0; to = 8 } ] leaf leaf)\n"),
    ("ask that the address of a result is a number", *number_for("apart")),
    ("leave out that no call comes to the load twice", r"(?s)\npub once : .*?\nonce = refl\n", r"\n"),
    ("say of another node what is the same", r"look_up run there", r"look_up run entry"),
    ("say something else of what is the same", r"≡ some at_parting", r"≡ look_up run there"),
    ("keep the secrets the same as well", r"(\n    → one\.pc ≡ base \+ parting\n)", r"\1    → s ≡ t\n"),
    ("read what isn't in its own part of the stack", r"(\nat_parting = known\n    \[ (?:[\w ]+, ){4}frame )\d+", r"\g<1>40000"),
    ("say nothing of the stack pointer at the load", r"(\nat_parting = known\n    \[ (?:[\w ]+, ){4})frame \d+", r"\1secret"),
    ("give what is the same another type", r"at_parting : Known", r"at_parting : Known → Known"),
]
ONCE_NO_OTHER = {"less has to be public", "another branch"}
ONCE_OTHER = [change for change in PARTING_OTHER if change[0] not in ONCE_NO_OTHER]

# And these for one of them each.
ASKED_OTHER = {
    "AppendLanes": [("room for as many as the length says", RULE + r"asked = )none", r"\g<1>some 1")],
    "AppendBytes": [("nothing about room", RULE + r"asked = )some 2", r"\g<1>none")],
    "MlKemSend8": [("another size of ML-KEM", r"(parameters = .*?number )0,", r"\g<1>1,")],
    "MlKem1024Send8": [("another size of ML-KEM", r"(parameters = .*?number )1,", r"\g<1>0,")],
    "MlKemReceive8": [
        ("another length of the ciphertext", r"(parameters = .*?number )1088", r"\g<1>1568"),
        ("any length of the key", r"(parameters = .*?)number 2400", r"\1public"),
        ("another size of ML-KEM", r"(parameters = .*?number )0,", r"\g<1>1,"),
    ],
    "MlKemKeys8": [
        ("another length of the public key", r"(parameters = .*?number )1184", r"\g<1>1568"),
        ("any length of the private key", r"(parameters = .*?)number 2400", r"\1public"),
        ("another size of ML-KEM", r"(parameters = .*?number )0,", r"\g<1>1,"),
    ],
    "MlKem1024Receive8": [
        ("another length of the ciphertext", r"(parameters = .*?number )1568", r"\g<1>1088"),
        ("any length of the key", r"(parameters = .*?)number 3168", r"\1public"),
        ("another size of ML-KEM", r"(parameters = .*?number 3168, .*?number )1,", r"\g<1>0,"),
    ],
    "MlKem1024Keys8": [
        ("another length of the public key", r"(parameters = .*?number )1568", r"\g<1>1184"),
        ("any length of the private key", r"(parameters = .*?)number 3168", r"\1public"),
        ("another size of ML-KEM", r"(parameters = .*?number )1,", r"\g<1>0,"),
    ],
    "MlKem8": [("nothing about the private part", r", record \{ through = 7; place = 13959; is = 1 \}", r"")],
}


def with_padding(certificate: str, library: audit.Library) -> str:
    """The certificate with one more function in its bytes, which the proof doesn't go over."""
    start = certificate.index("\ntext = ")
    first = min(int(address) for address in re.findall(r"\(fork (\d+) \[", certificate[start : certificate.index("\n\n", start)]))
    address = min(library)
    if address >= first:
        sys.exit("test_audit: there is no function in front of those in the certificate")
    piece = f"(fork {address} [ {', '.join(map(str, library[address][1]))} ] leaf leaf)"
    return certificate[:start] + certificate[start:].replace("leaf", piece, 1)


def hides_the_end() -> None:
    """A certificate whose theorems are in a comment, if only a line feed ends one. A carriage return has to be seen as what it is."""
    certificate = audit.read(audit.ROOT / "proof/src/AppendByte.antt")
    start = certificate.index("\npub same_for_all : ") + 1
    with tempfile.TemporaryDirectory() as folder:
        changed = Path(folder) / "Changed.antt"
        changed.write_bytes((certificate[:start] + "--\r" + certificate[start:].replace("\n", "\r")).encode())
        try:
            audit.audit(audit.read(changed), audit.functions((audit.ROOT / audit.PROGRAMS["AppendByte"]).read_bytes()))
        except SystemExit:
            return
    sys.exit("test_audit: a certificate passes the audit with its theorems in a comment")


def main() -> None:
    hides_the_end()
    tried = 1
    for name, expected in audit.CLAIMS.items():
        library = audit.functions((audit.ROOT / audit.PROGRAMS[name]).read_bytes())
        certificate = (audit.ROOT / f"proof/src/{name}.antt").read_text()
        refused, other = (TREE_REFUSED, TREE_OTHER) if expected.told is None else (RANGES_REFUSED, RANGES_OTHER)
        if name == "Hash":
            refused, other = STATE_REFUSED, STATE_OTHER
        if name.startswith("Ed448Sign"):
            refused, other = ACROSS_REFUSED, ACROSS_OTHER
        everywhere = REFUSED
        if expected.given:
            everywhere, refused, other = [change for change in REFUSED if change[0] not in NOT_THERE], NUMBERS_REFUSED, NUMBERS_OTHER + ASKED_OTHER.get(name, [])
        others = OTHER_CLAIMS
        if expected.begins:
            everywhere, refused, other = [change for change in REFUSED if change[0] not in NOT_THERE], COPIES_REFUSED, COPIES_OTHER + ASKED_OTHER.get(name, [])
            others = [change for change in OTHER_CLAIMS if change[0] not in COPIES_NO_OTHER]
        if expected.partings:
            everywhere, refused, other = [change for change in REFUSED if change[0] not in NOT_THERE], PARTING_REFUSED, PARTING_OTHER
        if expected.reads:
            refused, other = ONCE_REFUSED, ONCE_OTHER
        if expected.partings:
            other = other + ASKED_OTHER.get(name, [])
        if expected.rule:
            # What is changed about the ranges is tried where it fits. It all fits the certificate without a rule.
            fits = [change for change in RANGES_REFUSED if re.search(change[1], certificate) and change[0] != MESSAGE]
            refused, other = RULE_REFUSED + fits, RULE_OTHER + ASKED_OTHER.get(name, [])
        # Without this, an audit that refuses everything would pass.
        if audit.audit(certificate, library)[0] != expected:
            sys.exit(f"test_audit: {name} doesn't claim what it should")
        try:
            audit.audit(with_padding(certificate, library), library)
            sys.exit(f"test_audit: {name} passes the audit with a function that the proof doesn't go over")
        except SystemExit as refusal:
            if "the proof doesn't go over" not in str(refusal) or "test_audit" in str(refusal):
                raise
        tried += 1
        # The four that differ only in how the stack pointer is placed have the same frame, so the changes are made to one of them.
        if expected.tilt not in (None, 8):
            continue
        if expected.tilt:
            refused = [*refused, ("put the stack where no caller has it", r"(layout = record \{ depth = )\d+", rf"\g<1>{expected.below + 1}")]
        for changes, is_refused in ((everywhere + refused, True), (others + other, False)):
            for what, pattern, new in changes:
                if "exits" in pattern and not expected.exits:
                    continue
                changed, count = re.subn(pattern, new, certificate, count=1)
                if not count or changed == certificate:
                    sys.exit(f"test_audit: couldn't {what} in {name}")
                tried += 1
                try:
                    claim, _, _ = audit.audit(changed, library)
                except SystemExit as refusal:
                    if is_refused:
                        continue
                    sys.exit(f"test_audit: {name} is refused with another claim, {what}: {refusal}")
                if is_refused or claim == expected:
                    sys.exit(f"test_audit: {name} passes the audit with this change: {what}")
    print(f"The audit catches all {tried} changes.")


if __name__ == "__main__":
    main()
