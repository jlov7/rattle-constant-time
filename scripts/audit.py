#!/usr/bin/env python3
"""Compares certificates with the compiled program, byte by byte, and says what each of them claims.

AnTT proves a theorem about the bytes that are written in a certificate. It never sees the program itself. This script closes
that gap: it reads the functions out of the program and checks that they are the ones in the certificate. It also reads the
parts of a certificate that belong to the statement: where it starts, what is public, where the watch may end, how much stack
counts as the function's own, and what it writes through its parameters. All that isn't data, such as where each name comes
from and what the theorems say, has to be as in scripts/frame.antt. What it can't read in full, it refuses.

usage: scripts/audit.py                           the two certificates here, which have to claim what the README says
       scripts/audit.py PROGRAM CERTIFICATE...    others. Whether what they claim is enough is for you to judge.
"""
import re
import struct
import sys
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
FRAME = (ROOT / "scripts/frame.antt").read_text()
REGISTERS = "rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15".split()

Library = dict[int, tuple[str, bytes]]


class Claim(NamedTuple):
    entry: str
    # Registers that the theorem takes to be the same in both calls. r14 and r15 are Rattle's own.
    public: tuple[str, ...]
    # The function's own part of the stack: this far down from the stack pointer on entry, and this far up.
    below: int
    above: int
    # What it writes through its parameters: the register, and the bytes from where it points.
    writes: tuple[tuple[str, int, int], ...]
    # Where the watch may end, other than by returning.
    exits: tuple[str, ...]
    # Parameters on the stack that are taken to be the same, by number.
    arguments: tuple[int, ...] = ()
    # What the stack pointer has to leave on entry when divided by 64, if that matters.
    tilt: int | None = None


RESULT = (("rdi", 0, 32),)
CLAIMS = {
    "X25519": Claim("x25519::curve25519_51::ecdh", ("rdx", "rsi", "rdi", "r14", "r15"), 1464, 8, RESULT, ("_overflow",)),
    "PublicKey": Claim("x25519::curve25519_51::secret_to_public", ("rsi", "rdi", "r14", "r15"), 1432, 8, RESULT, ("_overflow",)),
}
# The part that the theorem is about, in full.
PART = re.compile(
    r"  layout = record \{ depth = (\d+); span = (\d+); size = (\d+); frozen = true; aligned = (true|false) \};\n"
    r"  start = (\d+);\n"
    r"  parameters = \[ ((?:public|secret)(?:, (?:public|secret)){15}) \];\n"
    r"  arguments = (?:\[\]|\[ ((?:true|false)(?:, (?:true|false))*) \]);\n"
    r"  nodes = nodes;\n  entry = 0;\n  left = none;\n"
)
# The definitions that differ from one certificate to another. The rest of the file is the frame.
DATA = re.compile(
    r"^abbrev (?:pub )?(lines : Code|text : Text|labels : Labels|reach : Reach|certificate : Certificate|part\d* : Part"
    r"|nodes\d* : Tree Node|s\d+ : List (?:Value|Slot|Bool))\n(\w+) = .*\n(?:[ }].*\n)*",
    re.M,
)
# All that data is written with, apart from numbers and names like `Op.Mov`. It has no word that could give another a new meaning.
WORDS = re.compile(
    r"\d+|[A-Z]\w*\.[A-Z]\w*|s\d+|nodes\d*|part\d*|=|∷"
    r"|fork|leaf|tt|record|some|none|true|false|pos|negsuc|r|x|b|line|node|call|known|is|slot|plain|off"
    r"|public|secret|frame|code|home|number|saved|kept|beyond"
    r"|layout|depth|span|size|frozen|aligned|start|parameters|arguments|entry|left|registers|vectors|highs"
    r"|main|others|exits|register|from|to"
)
# What is claimed of the whole: which part is the first, and where the watch may end.
WHOLE = re.compile(r"  main = part;\n  others = ([^;]*);\n  exits = ([^;]*);\n")
NOTES = {"_overflow": " (where Rattle reports that the stack is used up)"}
THEOREMS = ("same_for_all", "on_the_processor")


def functions(elf: bytes) -> Library:
    """The functions in an ELF file's symbol table: address to name and bytes. The bytes are those that a loader puts there."""
    if elf[:6] != b"\x7fELF\x02\x01":
        sys.exit("audit: not a 64-bit little-endian ELF file")

    def table(at: int, sizes: int, layout: str) -> list[tuple[int, ...]]:
        start, (size, count) = struct.unpack_from("<Q", elf, at)[0], struct.unpack_from("<HH", elf, sizes)
        return [struct.unpack_from(layout, elf, start + i * size) for i in range(count)]

    sections = table(40, 58, "<IIQQQQIIQQ")
    loaded = [(s[3], s[3] + s[5], s[2]) for s in table(32, 54, "<IIQQQQQQ") if s[0] == 1]  # PT_LOAD
    found: Library = {}
    for kind, start, length, link in ((s[1], s[4], s[5], s[6]) for s in sections):
        if kind != 2:  # SHT_SYMTAB
            continue
        names = sections[link][4]
        for at in range(start, start + length, 24):
            name, info, _, section, address, extent = struct.unpack_from("<IBBHQQ", elf, at)
            if info & 15 != 2 or not extent or not section:  # STT_FUNC with a body
                continue
            text = elf[names + name : elf.index(b"\0", names + name)].decode(errors="replace")
            if not text.isprintable():
                sys.exit(f"audit: a function has the name {text!r}")
            places = [offset + address - low for low, high, offset in loaded if low <= address and address + extent <= high]
            if len(places) != 1:
                sys.exit(f"audit: {text} isn't at one place in what is loaded")
            code = elf[places[0] : places[0] + extent]
            other, same = found.get(address, (text, code))
            if same != code:
                sys.exit(f"audit: {text} and {other} start at one place and differ in length")
            found[address] = (text if other == text else f"{other}, also called {text}", code)
    return found


def one(pattern: str, text: str) -> str:
    """The only match of a pattern."""
    matches = re.findall(pattern, text, re.M | re.S)
    if len(matches) != 1:
        sys.exit(f"audit: expected one match of {pattern!r}, found {len(matches)}")
    return matches[0]


def without_comments(text: str) -> str:
    """A comment is a line of its own here. Without them, what is read is what AnTT reads."""
    text = re.sub(r"^--.*\n", "", text, flags=re.M)
    if "--" in text or "{-" in text:
        sys.exit("audit: a comment where none is expected")
    return text


def read_tree(tree: str) -> dict[int, str]:
    """What a tree has at each number. The numbers have to be in order, or AnTT's `look_up` wouldn't find them all."""
    found: dict[int, str] = {}
    tokens = re.findall(r"\(fork \d+ (?:\[ [^\[\]]* \]|\w+)|leaf|\)|\S+", tree)[::-1]

    def read(low: int, high: float) -> None:
        token = tokens.pop() if tokens else ""
        if token == "leaf":
            return
        fork = re.fullmatch(r"\(fork (\d+) (.*)", token)
        if not fork or not low <= int(fork[1]) < high:
            sys.exit(f"audit: a tree can't be read at {token!r}")
        key = int(fork[1])
        found[key] = fork[2]
        read(low, key)
        read(key + 1, high)
        if not tokens or tokens.pop() != ")":
            sys.exit("audit: a tree doesn't end where it should")

    read(0, float("inf"))
    if tokens:
        sys.exit("audit: there is more after a tree")
    return found


def read_list(text: str, item: str) -> list[tuple[str, ...]]:
    """The items of a list, each of which has to match."""
    items = [re.fullmatch(item, i) for i in text.removeprefix("[ ").removesuffix(" ]").split(", ")]
    if not all(items):
        sys.exit(f"audit: a list can't be read: {text[:80]}")
    return [i.groups() for i in items if i]


def audit(certificate: str, library: Library) -> tuple[Claim, dict[int, int]]:
    """Stops at the first thing that is wrong. Gives the claim, and the functions in the certificate: address to length."""
    certificate = without_comments(certificate)
    if re.search(r"(?![0-9])\d|(?![ \n])\s", certificate):
        sys.exit("audit: a digit or a space that AnTT doesn't read as one")
    names = set()
    for definition in DATA.finditer(certificate):
        name, body = definition[2], definition[0].split(f"\n{definition[2]} = ", 1)[-1]
        odd = next((word for word in re.findall(r"[^\s()\[\]{},;]+", body) if not WORDS.fullmatch(word)), None)
        if definition[1].split()[0] != name or name in names or odd:
            sys.exit(f"audit: the definition of {name} can't be read" + (f" at {odd[:40]!r}" if odd else ""))
        names.add(name)
    frame = re.sub(r"\n{3,}", "\n\n", DATA.sub("", certificate)).strip()
    if frame != without_comments(FRAME.split("\n\n", 1)[1]).strip():
        sys.exit("audit: what isn't data is not as in scripts/frame.antt")

    # The certificate has the code in pieces, each with its address.
    pieces = read_tree(one(r"^abbrev pub text : Text\ntext = (.*?)\n\n", certificate))
    covered: dict[int, int] = {}
    for address, piece in sorted(pieces.items()):
        code = [int(byte) for (byte,) in read_list(piece, r"(\d+)")]
        start = max((a for a in library if a <= address), default=None)
        if start is None or list(library[start][1][address - start :][: len(code)]) != code:
            sys.exit(f"audit: the bytes at {address} are not those of the program")
        if address != start + covered.get(start, 0):
            sys.exit(f"audit: the piece at {address} doesn't follow the one before it")
        covered[start] = covered.get(start, 0) + len(code)
    for start, length in covered.items():
        if length != len(library[start][1]):
            sys.exit(f"audit: only {length} bytes of {library[start][0]} are in the certificate")

    part = PART.fullmatch(one(r"^part = record \{\n(.*?)^\}\n\n", certificate))
    whole = WHOLE.fullmatch(one(r"^certificate = record \{\n(.*?)^\}\n\n", certificate))
    if not part or not whole or not all(re.fullmatch(r"part\d+", other) for other in read_tree(whole[1]).values()):
        sys.exit("audit: the part that the theorem is about can't be read")
    depth, span, size, start = (int(part[i]) for i in (1, 2, 3, 5))
    if size != max(address + len(code) for address, (_, code) in library.items()):
        sys.exit("audit: the size of the program is another one")
    if start not in covered:
        sys.exit("audit: the function that the theorem is about is not in the certificate")
    exits = read_tree(whole[2])
    if not exits.keys() <= library.keys():
        sys.exit("audit: the watch may end at a place that isn't the start of a function")
    writes = read_tree(one(r"^reach = (.*?)\n\n", certificate)).get(0)
    extent = r"record \{ register = (\d+); from = (\d+); to = (\d+) \}"
    extents = [(int(r), int(a), int(b)) for r, a, b in read_list(writes, extent)] if writes else []
    if not all(r < len(REGISTERS) and a < b for r, a, b in extents):
        sys.exit("audit: what the function writes can't be read")
    claim = Claim(
        entry=library[start][0],
        public=tuple(name for name, label in zip(REGISTERS, part[6].split(", ")) if label == "public"),
        below=depth,
        above=span - depth,
        writes=tuple((REGISTERS[r], a, b) for r, a, b in extents),
        exits=tuple(library[address][0] for address in exits),
        arguments=tuple(i for i, label in enumerate((part[7] or "").split(", ")) if label == "true"),
        tilt=depth % 64 if part[4] == "true" else None,
    )
    return claim, covered


def describe(claim: Claim, covered: dict[int, int]) -> str:
    """The claim in words."""
    public = [*claim.public, *(f"parameter {i + 1} on the stack" for i in claim.arguments)]
    writes = [f"bytes {a} to {b - 1} from {register}" for register, a, b in claim.writes]
    lines = [
        claim.entry,
        f"  the certificate has the bytes of {len(covered)} function{'s' * (len(covered) > 1)} of the program, {sum(covered.values())} in all",
        f"  taken to be the same in both calls: {', '.join(public)}",
        "    (and the stack pointer, the rights to memory, and the return address, which isn't in this code. r14 and r15 are Rattle's own.)",
        "  may be secret: everything else",
        f"  its own part of the stack: from {claim.below} bytes below the stack pointer on entry to {claim.above} above",
        f"  has to be off that part: {', '.join(writes) or 'nothing'}",
        f"  the watch ends: on return{''.join(f', or at {name}{NOTES.get(name, '')}' for name in claim.exits)}",
    ]
    if claim.tilt is not None:
        lines.append(f"  only for calls where the stack pointer leaves {claim.tilt} when divided by 64")
    return "\n".join(lines)


def main() -> None:
    page = (ROOT / "docs/PROOF.md").read_text()
    for theorem in THEOREMS:
        if one(rf"^(pub {theorem} : .*?)\n{theorem}\b", FRAME) not in page:
            sys.exit(f"audit: `{theorem}` doesn't read as it does in docs/PROOF.md")

    if len(sys.argv) == 2:
        sys.exit("usage: scripts/audit.py [PROGRAM CERTIFICATE...]")
    if len(sys.argv) > 2:
        library = functions(Path(sys.argv[1]).read_bytes())
        for name in sys.argv[2:]:
            print(describe(*audit(Path(name).read_text(), library)))
        return

    library = functions((ROOT / "x25519/library.elf").read_bytes())
    everything: set[int] = set()
    for name, expected in CLAIMS.items():
        claim, covered = audit((ROOT / f"proof/src/{name}.antt").read_text(), library)
        if claim != expected:
            sys.exit(f"audit: {name} doesn't claim what it should, but this:\n{describe(claim, covered)}")
        everything |= covered.keys()
        print(describe(claim, covered))
    print(f"Together {len(everything)} functions, {sum(len(library[a][1]) for a in everything)} bytes.")


if __name__ == "__main__":
    main()
