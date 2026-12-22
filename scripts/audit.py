#!/usr/bin/env python3
"""Compares the certificates with the compiled library, byte by byte.

AnTT proves the theorems about the bytes that are written in proof/src/X25519.antt and proof/src/PublicKey.antt. It never sees
the library itself. This script closes that gap: it reads the functions out of x25519/library.elf and checks that they are the
ones in each certificate. It also checks the parts of a certificate that belong to the statement: where it starts, what is public, where the watch may
end, how much stack counts as the function's own, and where the result goes. All that isn't data, such as where each name
comes from and what the theorems say, has to be as in scripts/frame.antt. What it can't read in full, it refuses.

usage: scripts/audit.py
"""
import re
import struct
import sys
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent


class Claim(NamedTuple):
    entry: str
    # Registers that the theorem takes to be the same in both calls: the pointers, and Rattle's own r14 and r15.
    public: dict[int, str]
    # How far the function's own part of the stack goes down from the stack pointer on entry.
    depth: int


CLAIMS = {
    "X25519": Claim("x25519::curve25519_51::ecdh", {2: "rdx", 6: "rsi", 7: "rdi", 14: "r14", 15: "r15"}, 1464),
    "PublicKey": Claim("x25519::curve25519_51::secret_to_public", {6: "rsi", 7: "rdi", 14: "r14", 15: "r15"}, 1432),
}
# Where the watch may end, other than by returning: Rattle's own report that the stack is used up.
EXIT = "_overflow"
# The part that the theorem is about, in full. The words in capitals come from the claim. The span has the return address too.
PART = """\
  layout = record { depth = DEPTH; span = SPAN; size = 82612; frozen = true; aligned = false };
  start = START;
  parameters = [ PARAMETERS ];
  arguments = [];
  nodes = nodes;
  entry = 0;
  left = none;
"""
# The definitions that differ from one certificate to another. The rest of the file is the frame.
DATA = re.compile(
    r"^abbrev (?:pub )?(lines : Code|text : Text|labels : Labels|reach : Reach|certificate : Certificate|part\d* : Part"
    r"|nodes\d* : Tree Node|s\d+ : List (?:Value|Slot|Bool))\n(\w+) = .*\n(?:[ }].*\n)*",
    re.M,
)
THEOREMS = ("same_for_all", "on_the_processor")
RESULT = "record { register = 7; from = 0; to = 32 }"


def functions(elf: bytes) -> dict[int, tuple[str, bytes]]:
    """The functions in an ELF file's symbol table: address to name and bytes."""
    if elf[:6] != b"\x7fELF\x02\x01":
        sys.exit("audit: not a 64-bit little-endian ELF file")
    offset, size, count = struct.unpack_from("<Q", elf, 40)[0], *struct.unpack_from("<HH", elf, 58)
    sections = [struct.unpack_from("<IIQQQQIIQQ", elf, offset + i * size) for i in range(count)]
    found = {}
    for kind, start, length, link in ((s[1], s[4], s[5], s[6]) for s in sections):
        if kind != 2:  # SHT_SYMTAB
            continue
        names = sections[link][4]
        for at in range(start, start + length, 24):
            name, info, _, section, address, extent = struct.unpack_from("<IBBHQQ", elf, at)
            if info & 15 != 2 or not extent or section >= count:  # STT_FUNC with a body
                continue
            begin = sections[section][4] + address - sections[section][3]
            text = elf[names + name : elf.index(b"\0", names + name)].decode()
            found[address] = (text, elf[begin : begin + extent])
    return found


def one(pattern: str, text: str) -> str:
    """The only match of a pattern."""
    matches = re.findall(pattern, text, re.M | re.S)
    if len(matches) != 1:
        sys.exit(f"audit: expected one match of {pattern!r}, found {len(matches)}")
    return matches[0]


def look_up(tree: str, key: int) -> str | None:
    """What a tree of lists has at a key, found as AnTT's `look_up` finds it."""
    tokens = re.findall(r"\(fork \d+ \[ [^\[\]]* \]|leaf|\)|\S+", tree)[::-1]

    def read() -> tuple | None:
        token = tokens.pop() if tokens else ""
        if token == "leaf":
            return None
        fork = re.fullmatch(r"\(fork (\d+) \[ (.*) \]", token)
        if not fork:
            sys.exit(f"audit: a tree can't be read at {token!r}")
        less, more = read(), read()
        if not tokens or tokens.pop() != ")":
            sys.exit("audit: a tree doesn't end where it should")
        return int(fork[1]), fork[2], less, more

    node = read()
    if tokens:
        sys.exit("audit: there is more after a tree")
    while node and node[0] != key:
        node = node[2] if key < node[0] else node[3]
    return node[1] if node else None


def audit(certificate: str, claim: Claim, library: dict[int, tuple[str, bytes]]) -> dict[int, int]:
    """Stops at the first thing that isn't as claimed. Gives the functions in the certificate: address to length."""

    # A comment is a line of its own here. Without them, what is read below is what AnTT reads.
    certificate = re.sub(r"^--.*\n", "", certificate, flags=re.M)
    if "--" in certificate or "{-" in certificate:
        sys.exit("audit: a comment where none is expected")

    data = DATA.findall(certificate)
    if any(head.split()[0] != name for head, name in data) or len({name for _, name in data}) != len(data):
        sys.exit("audit: a definition can't be read")
    frame = re.sub(r"\n{3,}", "\n\n", DATA.sub("", certificate)).strip()
    if frame != re.sub(r"^--.*\n", "", (ROOT / "scripts/frame.antt").read_text(), flags=re.M).strip():
        sys.exit("audit: what isn't data is not as in scripts/frame.antt")

    # The certificate has the code in pieces, each with its address.
    text = one(r"^abbrev pub text : Text\ntext = (.*?)\n\n", certificate)
    piece = r"\(fork (\d+) \[ (\d+(?:, \d+)*) \]"
    if re.sub(r"leaf|[()\s]", "", re.sub(piece, "", text)):
        sys.exit("audit: part of the code can't be read")
    pieces = [(int(a), bytes(map(int, b.split(", ")))) for a, b in re.findall(piece, text)]
    covered: dict[int, int] = {}
    for address, code in pieces:
        start = max((a for a in library if a <= address), default=None)
        if start is None or library[start][1][address - start :][: len(code)] != code:
            sys.exit(f"audit: the bytes at {address} are not those of the library")
        covered[start] = covered.get(start, 0) + len(code)
    for start, length in covered.items():
        if length != len(library[start][1]):
            sys.exit(f"audit: only {length} bytes of {library[start][0]} are in the certificate")
    if len({address for address, _ in pieces}) != len(pieces):
        sys.exit("audit: a piece of the code is there twice")

    named = {name: address for address, (name, _) in library.items()}
    if named[claim.entry] not in covered:
        sys.exit(f"audit: {claim.entry} is not in the certificate")
    labels = ", ".join("public" if register in claim.public else "secret" for register in range(16))
    words = {"DEPTH": claim.depth, "SPAN": claim.depth + 8, "START": named[claim.entry], "PARAMETERS": labels}
    expected = re.sub("|".join(words), lambda m: str(words[m[0]]), PART)
    if one(r"^part = record \{\n(.*?)^\}", certificate) != expected:
        sys.exit("audit: the start, the stack, or what is public is not as expected")
    whole = one(r"^certificate = record \{\n(.*?)^\}", certificate)
    if one(r"^  main = (.*?);$", whole) != "part":
        sys.exit("audit: the theorem is about another part of the certificate")
    if one(r"^  exits = (.*?);$", whole) != f"(fork {named[EXIT]} tt leaf leaf)":
        sys.exit(f"audit: the watch may end elsewhere than at {EXIT}")
    if look_up(one(r"^reach = (.*?)\n\n", certificate), 0) != RESULT:
        sys.exit("audit: the function writes something else through its parameters")

    page = (ROOT / "docs/PROOF.md").read_text()
    for theorem in THEOREMS:
        if one(rf"^(pub {theorem} : .*?)\n{theorem}\b", certificate) not in page:
            sys.exit(f"audit: `{theorem}` doesn't read as it does in docs/PROOF.md")

    return covered


def main() -> None:
    library = functions((ROOT / "x25519/library.elf").read_bytes())
    everything: set[int] = set()
    for name, claim in CLAIMS.items():
        covered = audit((ROOT / f"proof/src/{name}.antt").read_text(), claim, library)
        everything |= covered.keys()
        print(f"{name}: {len(covered)} functions, {sum(covered.values())} bytes, the same as in the library.")
        print(f"  It starts at {claim.entry}. Public: {', '.join(claim.public.values())}.")
        print(f"  The watch ends on return, or at {EXIT}.")
    print(f"Together {len(everything)} functions, {sum(len(library[a][1]) for a in everything)} bytes:")
    for start in sorted(everything):
        print(f"  {library[start][0]}  {len(library[start][1])} bytes")


if __name__ == "__main__":
    main()
