#!/usr/bin/env python3
"""Compares certificates with the compiled program, byte by byte, and says what each of them claims.

AnTT proves a theorem about the bytes that are written in a certificate. It never sees the program itself. This script closes
that gap: it reads the functions out of the program and checks that they are the ones in the certificate. It also reads the
parts of a certificate that belong to the statement: where it starts, what is public, where the watch may end, how much stack
counts as the function's own, and what it writes through its parameters. All that isn't data, such as where each name comes
from and what the theorems say, has to be as in scripts/frame.antt, in scripts/frame-ranges.antt for a certificate that also
says what in memory is public, in scripts/frame-state.antt for a function that keeps a state on its own stack, in
scripts/frame-across.antt for one that also calls functions with parts of their own, in scripts/frame-numbers.antt for one where
the caller says what a few public bytes are, in scripts/frame-copies.antt for one that also copies such numbers and goes by indexes
that are only known to be below a limit, in scripts/frame-parting.antt for one that also has a few branches where two calls may part, or
in scripts/frame-once.antt for one where they may part at one load, which no call comes to twice.
What it can't read in full, it refuses.

usage: scripts/audit.py                           the certificates here, which have to claim what docs/PROOF.md says
       scripts/audit.py PROGRAM CERTIFICATE...    others. Whether what they claim is enough is for you to judge.
"""
import re
import struct
import sys
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
# What a certificate has apart from its data. The second kind also speaks of ranges of memory. The third is for a function that
# keeps a state in its own part of the stack, and the fourth for one that also calls functions with parts of their own. The fifth is
# for one whose loops hang on a few public bytes, which the caller says, and the sixth for one that also copies such numbers and stores
# at an index that is only known to be below a limit. The seventh is for one that also has a few branches where two calls may part,
# and the last for one where they may part at one load only, on what it reads.
FRAMES = {name: (ROOT / f"scripts/{name}.antt").read_text() for name in ("frame", "frame-ranges", "frame-state", "frame-across", "frame-numbers", "frame-copies", "frame-parting", "frame-once")}
REGISTERS = "rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15".split()

Library = dict[int, tuple[str, bytes]]


class Range(NamedTuple):
    """Bytes from where a register points on entry: from `start` up to `end`, and `unit` more for each one that `count` holds."""
    register: str
    start: int
    end: int
    unit: int = 0
    count: str = ""


class Rule(NamedTuple):
    """What a number of four bytes in memory has to keep to when the function is called: it is below a limit, and both are
    multiples of `step`. Both are at a fixed distance from where a register points. Without a `limit`, that is `most`. With what
    `asked` holds added, it is still at most the limit. If `rounded`, the limit is a multiple of 8."""
    register: str
    place: int
    limit: int | None
    step: int
    most: int
    asked: str | None = None
    rounded: bool = False


class Claim(NamedTuple):
    entry: str
    # Registers that the theorem takes to be the same in both calls. r14 and r15 are Rattle's own.
    public: tuple[str, ...]
    # The function's own part of the stack: this far down from the stack pointer on entry, and this far up.
    below: int
    above: int
    # What it writes through its parameters.
    writes: tuple[Range, ...]
    # Where the watch may end, other than by returning.
    exits: tuple[str, ...]
    # Parameters on the stack that are taken to be the same, by number.
    arguments: tuple[int, ...] = ()
    # What the stack pointer has to leave on entry when divided by 64, if that matters.
    tilt: int | None = None
    # What in memory has to be public, and what may not be, as secrets are stored there. None if the certificate doesn't say.
    told: tuple[Range, ...] | None = None
    apart: tuple[Range, ...] | None = None
    rule: Rule | None = None
    # Whether what in memory is taken to be the same has to be read-only.
    read_only: bool = True
    # Registers that have to hold this number, and bytes in memory that have to be this: register, distance and value.
    numbers: tuple[tuple[str, int], ...] = ()
    given: tuple[tuple[str, int, int], ...] = ()
    # Whether `andps`, `andnps` and `orps` count as steady too, which aren't on Intel's list.
    bitwise: bool = False
    # A table of constants in the program, which has to be public: where it starts and how long it is.
    table: tuple[int, int] | None = None
    # Bytes that the caller has to leave on the stack: how far above the stack pointer on entry, and value.
    begins: tuple[tuple[int, int], ...] = ()
    # The branches where two calls may go different ways, by their places in the program. After the first time, nothing is said.
    partings: tuple[int, ...] = ()
    reads: tuple[int, int] | None = None  # What the one load where two calls may part reads: how far above the stack pointer, how much.


RESULT = (Range("rdi", 0, 32),)
WORDS_OUT = Range("rsi", 0, 0, 8, "rcx")
# A function that both of these call rounds its stack pointer down to a multiple of 64. So there is a certificate for each number that
# the stack pointer can leave on entry when divided by 64, and how far down each goes.
KEY_DEPTHS = {8: 4680, 24: 4696, 40: 4648, 56: 4664}
SIGN_DEPTHS = {8: 6088, 24: 6104, 40: 6056, 56: 6072}
SEND_DEPTHS = {8: 42248, 24: 42264, 40: 42216, 56: 42232}
SERVER_DEPTHS = {8: 44616, 24: 44632, 40: 44648, 56: 44600}
KEYS_DEPTHS = {8: 46024, 24: 46040, 40: 46056, 56: 46008}
CLIENT_DEPTHS = {8: 52232, 24: 52248, 40: 52200, 56: 52216}
KEM_DEPTHS = {8: 20552, 24: 20504, 40: 20520, 56: 20536}
ENCAPS_DEPTHS = {8: 14216, 24: 14232, 40: 14248, 56: 14264}
RECEIVE_DEPTHS = {8: 48520, 24: 48536, 40: 48488, 56: 48504}
MAKE_DEPTHS = {8: 42312, 24: 42328, 40: 42344, 56: 42360}
# The two sizes of ML-KEM, which take the same room on the stack: for each the number that the library has for it, where the public part of
# the private key begins, and the lengths of the public key, of the private key and of the ciphertext.
SIZES = {"MlKem": (0, 1152, 1184, 2400, 1088), "MlKem1024": (1, 1536, 1568, 3168, 1568)}
CLAIMS = {
    "X25519": Claim("x25519::curve25519_51::ecdh", ("rdx", "rsi", "rdi", "r14", "r15"), 1464, 8, RESULT, ("_overflow",)),
    "PublicKey": Claim("x25519::curve25519_51::secret_to_public", ("rsi", "rdi", "r14", "r15"), 1432, 8, RESULT, ("_overflow",)),
    "ExtractLanes": Claim(
        "sha3::sponge::impl-KeccakState::extract_lanes",
        ("rcx", "rsi", "rdi", "r14", "r15"),
        312,
        8,
        (WORDS_OUT, Range("rdi", 0, 208)),
        ("_overflow",),
        told=(Range("rdi", 200, 208),),
        apart=(WORDS_OUT, Range("rdi", 0, 200)),
        read_only=False,
    ),
    "AppendLanes": Claim(
        "sha3::sponge::impl-KeccakState::append_lanes",
        ("rcx", "rsi", "rdi", "r14", "r15"),
        296,
        8,
        (Range("rdi", 0, 208),),
        ("_overflow",),
        told=(Range("rdi", 200, 208),),
        apart=(Range("rdi", 0, 200),),
        rule=Rule("rdi", 204, 200, 8, 200),
        read_only=False,
    ),
    "AppendByte": Claim(
        "sha3::sponge::append_byte",
        ("rsi", "rdi", "r14", "r15"),
        0,
        8,
        (Range("rsi", 0, 4), Range("rdi", 0, 200)),
        (),
        told=(Range("rsi", 0, 4),),
        apart=(Range("rdi", 0, 200),),
        rule=Rule("rsi", 0, None, 1, 200),
        read_only=False,
    ),
    "AppendBytes": Claim(
        "sha3::sponge::impl-KeccakState::append_bytes",
        ("rdx", "rsi", "rdi", "r14", "r15"),
        8,
        8,
        (Range("rdi", 0, 208),),
        (),
        told=(Range("rdi", 204, 208),),
        apart=(Range("rdi", 0, 200),),
        rule=Rule("rdi", 204, None, 1, 200, "rdx"),
        read_only=False,
    ),
    "Append": Claim(
        "sha3::sponge::impl-KeccakState::append",
        ("rdx", "rsi", "rdi", "r14", "r15"),
        360,
        8,
        (Range("rdi", 0, 210),),
        ("_overflow",),
        told=(Range("rdi", 200, 208), Range("rdi", 209, 210)),
        apart=(Range("rdi", 0, 200),),
        rule=Rule("rdi", 204, 200, 1, 200, rounded=True),
        read_only=False,
    ),
    "Hash": Claim(
        "sha3::sha3_256",
        ("rdx", "rsi", "rdi", "r14", "r15"),
        824,
        8,
        (Range("rdx", 0, 32),),
        ("_overflow",),
        told=(),
        apart=(Range("rdx", 0, 32),),
        read_only=False,
    ),
    **{
        f"Ed448Key{tilt}": Claim("ed448::eddsa::public_key", ("rsi", "rdi", "r14", "r15"), depth, 8, (Range("rsi", 0, 57),), ("_overflow",), tilt=tilt)
        for tilt, depth in KEY_DEPTHS.items()
    },
    **{
        f"Ed448Sign{tilt}": Claim(
            "ed448::eddsa::sign",
            ("rcx", "rdx", "rsi", "rdi", "r8", "r9", "r14", "r15"),
            depth,
            8,
            (Range("r9", 0, 114),),
            ("_overflow",),
            tilt=tilt,
            told=(),
            apart=(Range("r9", 0, 114),),
        )
        for tilt, depth in SIGN_DEPTHS.items()
    },
    **{
        f"MlKem{tilt}": Claim(
            "mlkem::decapsulate",
            ("rcx", "rsi", "rdi", "r14", "r15"),
            depth,
            8,
            (Range("rcx", 0, 32),),
            ("_overflow",),
            tilt=tilt,
            told=(Range("rdi", 1, 6), Range("rdi", 13959, 13960)),
            apart=(Range("rcx", 0, 32),),
            read_only=False,
            numbers=(("rdx", 1088), ("r8", 32)),
            # A key for ML-KEM-768 that has its private part.
            given=(("rdi", 1, 3), ("rdi", 2, 2), ("rdi", 3, 2), ("rdi", 4, 10), ("rdi", 5, 4), ("rdi", 13959, 1)),
            bitwise=True,
        )
        for tilt, depth in KEM_DEPTHS.items()
    },
    **{
        f"MlKemEncaps{tilt}": Claim(
            "mlkem::encapsulate_ex",
            ("rdx", "rsi", "rdi", "r8", "r14", "r15"),
            depth,
            8,
            (Range("rdx", 0, 32), Range("r8", 0, 1088)),
            ("_overflow",),
            tilt=tilt,
            told=(Range("rdi", 1, 6),),
            apart=(Range("rdx", 0, 32), Range("r8", 0, 1088)),
            read_only=False,
            numbers=(("rcx", 32), ("r9", 1088)),
            # A key for ML-KEM-768.
            given=(("rdi", 1, 3), ("rdi", 2, 2), ("rdi", 3, 2), ("rdi", 4, 10), ("rdi", 5, 4)),
            bitwise=True,
        )
        for tilt, depth in ENCAPS_DEPTHS.items()
    },
    **{
        f"{kem}Send{tilt}": Claim(
            "mlkem::workflow::bob_encapsulate",
            ("rcx", "rsi", "r8", "r9", "r14", "r15"),
            depth,
            16,
            (Range("r8", 0, 32), Range("r9", 0, sent)),
            ("_overflow",),
            arguments=(0,),
            tilt=tilt,
            told=(Range("rsi", 0, public),),
            apart=(Range("r8", 0, 32), Range("r9", 0, sent)),
            read_only=False,
            # The size of ML-KEM, by its number in the library, and the length of the key.
            numbers=(("rdx", public), ("rdi", size)),
            bitwise=True,
            # Keccak's round constants.
            table=(8448, 192),
            # How much room there is for the ciphertext, in eight bytes.
            begins=tuple((8 + place, value) for place, value in enumerate(sent.to_bytes(8, "little"))),
        )
        for kem, (size, _, public, _, sent) in SIZES.items()
        for tilt, depth in SEND_DEPTHS.items()
    },
    **{
        f"{kem}Receive{tilt}": Claim(
            "mlkem::workflow::alice_decapsulate",
            ("rcx", "rsi", "r9", "r14", "r15"),
            depth,
            8,
            (Range("r9", 0, 32),),
            ("_overflow",),
            tilt=tilt,
            # The public key that is in the private one, and its hash.
            told=(Range("rsi", start, start + public + 32),),
            apart=(Range("r9", 0, 32),),
            read_only=False,
            # The size of ML-KEM, by its number in the library, and the lengths of the key and of the ciphertext.
            numbers=(("rdx", private), ("rdi", size), ("r8", sent)),
            bitwise=True,
            table=(8448, 192),
            # Whether a number in the key is too large.
            partings=(43308,),
        )
        for kem, (size, start, public, private, sent) in SIZES.items()
        for tilt, depth in RECEIVE_DEPTHS.items()
    },
    **{
        f"{kem}Keys{tilt}": Claim(
            "mlkem::workflow::alice_setup",
            ("rdx", "rsi", "r8", "r14", "r15"),
            depth,
            8,
            (Range("rdx", 0, public), Range("r8", 0, private)),
            ("_overflow",),
            tilt=tilt,
            told=(),
            apart=(Range("rdx", 0, public), Range("r8", 0, private)),
            read_only=False,
            # The size of ML-KEM, by its number in the library, and the lengths of the two keys.
            numbers=(("rcx", public), ("rdi", size), ("r9", private)),
            bitwise=True,
            table=(8448, 192),
            # Where the public seed is first read, which is a part of the public key.
            partings=(26489,),
            reads=(13200, 32),
        )
        for kem, (size, _, public, private, _) in SIZES.items()
        for tilt, depth in MAKE_DEPTHS.items()
    },
    **{
        f"Server{tilt}": Claim(
            "x25519mlkem768::server_respond",
            ("rcx", "rdx", "rsi", "rdi", "r8", "r14", "r15"),
            depth,
            8,
            (Range("rcx", 0, 1120), Range("r8", 0, 64)),
            ("_overflow",),
            tilt=tilt,
            told=(Range("rdi", 0, 1216),),
            apart=(Range("rcx", 0, 1120), Range("r8", 0, 64)),
            read_only=False,
            bitwise=True,
            table=(8448, 192),
            # Whether what X25519 gives is all zeros.
            partings=(77801,),
        )
        for tilt, depth in SERVER_DEPTHS.items()
    },
    **{
        f"Client{tilt}": Claim(
            "x25519mlkem768::client_finish",
            ("rdx", "rsi", "rdi", "r14", "r15"),
            depth,
            8,
            (Range("rdx", 0, 64),),
            ("_overflow",),
            tilt=tilt,
            # The ML-KEM public key that is in the private one, and its hash.
            told=(Range("rdi", 1152, 2368),),
            apart=(Range("rdx", 0, 64),),
            read_only=False,
            bitwise=True,
            table=(8448, 192),
            # Whether a number in the ML-KEM key is too large, and whether what X25519 gives is all zeros.
            partings=(43308, 79526),
        )
        for tilt, depth in CLIENT_DEPTHS.items()
    },
    **{
        f"ClientKeys{tilt}": Claim(
            "x25519mlkem768::client_share",
            ("rcx", "rdx", "rsi", "rdi", "r14", "r15"),
            depth,
            8,
            (Range("rcx", 0, 2432), Range("rdx", 0, 1216)),
            ("_overflow",),
            tilt=tilt,
            told=(),
            apart=(Range("rcx", 0, 2432), Range("rdx", 0, 1216)),
            read_only=False,
            bitwise=True,
            table=(8448, 192),
            # Where the public seed is first read, which is sent.
            partings=(26489,),
            reads=(13200, 32),
        )
        for tilt, depth in KEYS_DEPTHS.items()
    },
}
# The compiled program that each is about.
PROGRAMS = {
    "X25519": "x25519/library.elf",
    "PublicKey": "x25519/library.elf",
    "ExtractLanes": "sha3/library.elf",
    "AppendLanes": "sha3/library.elf",
    "AppendByte": "sha3/library.elf",
    "AppendBytes": "sha3/library.elf",
    "Append": "sha3/library.elf",
    "Hash": "sha3/library.elf",
    **{f"Ed448{what}{tilt}": "ed448/library.elf" for what in ("Key", "Sign") for tilt in KEY_DEPTHS},
    **{f"MlKem{what}{tilt}": "mlkem/library.elf" for what in ("", "Encaps", "Send", "Receive", "Keys", "1024Send", "1024Receive", "1024Keys") for tilt in KEM_DEPTHS},
    **{f"{who}{tilt}": "mlkem/library.elf" for who in ("Server", "Client", "ClientKeys") for tilt in SERVER_DEPTHS},
}
# The part that the theorem is about, in full.
PART = re.compile(
    r"  layout = record \{ depth = (\d+); span = (\d+); size = (\d+); frozen = (true|false); aligned = (true|false) \};\n"
    r"  start = (\d+);\n"
    r"  parameters = \[ ((?:public|secret|number \d+)(?:, (?:public|secret|number \d+)){15}) \];\n"
    r"  arguments = (?:\[\]|\[ ((?:true|false)(?:, (?:true|false))*) \]);\n"
    r"  nodes = nodes;\n  entry = 0;\n  left = none;\n"
)
# The definitions that differ from one certificate to another. The rest of the file is the frame.
DATA = re.compile(
    r"^abbrev (?:pub )?(lines : Code|text : Text|labels : Labels|reach : Reach|certificate : Certificate|part\d* : Part"
    r"|(?:reach|told|apart) : List Span|facts : Tree Facts|spills : Tree \(List Spill\)|rule : Option Rule|counts : Tree Count"
    r"|long : Option ℕ|rests : Tree Standing|exacts : Tree Exact"
    r"|place_of_state : Home|into_state : Marks|signature : List Span|lengths : Tree ℕ"
    r"|fact\d+ : Facts|spilt\d+ : List Spill|count\d+ : Count|rest\d+ : Standing|exact\d+ : Exact"
    r"|(?:told|apart) : Reach|layout : Layout|given : List Given|stages : List Stage|seen : Tree Seen|table : Table|begins : List Byte|(?:partings|loads) : List ℕ|singles : List From"
    r"|(?:parting|there) : ℕ|later : List \(ℕ × ℕ\)|at_parting : Known"
    r"|nodes\d* : Tree Node|s\d+ : List (?:Value|Slot|Bool|Byte|Bound|Spill)|c\d+ : (?:Copy|Range))\n(\w+) = .*\n(?:[ }].*\n)*",
    re.M,
)
# All that data is written with, apart from numbers and names like `Op.Mov`. It has no word that could give another a new meaning.
WORDS = re.compile(
    r"\d+|[A-Z]\w*\.[A-Z]\w*|s\d+|nodes\d*|part\d*|=|∷"
    r"|fork|leaf|tt|record|some|none|true|false|pos|negsuc|r|x|b|line|node|call|known|is|slot|plain|off"
    r"|public|secret|frame|code|home|number|saved|kept|beyond"
    r"|layout|depth|span|size|frozen|aligned|start|parameters|arguments|entry|left|registers|vectors|highs"
    r"|main|others|exits|register|from|to"
    r"|unit|count|told_public|off_apart|facts_are|spill|anything|parameter|short|under|exactly|untested|compared|against"
    r"|told_and_off|place|limit|step|most|asked|rounded|count_is|over|beneath|unclear|the_limit|past|left_is|gone|in_state|exact_is|byte|flags_are"
    r"|run|stage|through|copy|c\d+|no_copy|lane|range|no_range|less_than|length|inst|n"
    r"|(?:fact|spilt|count|rest|exact)\d+|into_state|marks|stretch|at|top|cf|pf|zf|sf|of"
)
# What is claimed of the whole: which part is the first, and where the watch may end.
WHOLE = re.compile(r"  main = part;\n  others = ([^;]*);\n  exits = ([^;]*);\n")
NOTES = {"_overflow": " (where Rattle reports that the stack is used up)"}
# The first of the theorems in each frame, and the section of docs/PROOF.md that has them.
STATEMENTS = {
    "frame": ("same_for_all", "## The theorem"),
    "frame-ranges": ("same_for_all", "### A rule about a number in memory: taking a message in"),
    "frame-state": ("same_for_all", "### A whole hash"),
    "frame-across": ("same_for_all", "### Ed448"),
    "frame-numbers": ("same_for_all", "### ML-KEM-768 decapsulation"),
    "frame-copies": ("same_for_all", "### ML-KEM-768, the sender's whole operation"),
    "frame-parting": ("same_or_parted", "### X25519MLKEM768, where two calls may part"),
    "frame-once": ("same_or_parted", "#### The client's key pair"),
}


def read(certificate: Path) -> str:
    """The text as it is. `read_text` would make a line end of a carriage return, and AnTT may not."""
    return certificate.read_bytes().decode()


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


def read_lines(text: str) -> dict[int, int]:
    """Where each instruction that the proof goes over starts and ends."""
    short, at = "", 0
    while (start := text.find("(line ", at)) >= 0:
        depth = 0
        for parenthesis in re.finditer(r"[()]", text[start:]):
            depth += 1 if parenthesis[0] == "(" else -1
            if depth == 0:
                break
        end = start + parenthesis.end()
        short, at = short + text[at:start] + text[start : end - 1].rsplit(" ", 1)[-1], end
    lines = {address: int(after) for address, after in read_tree(short + text[at:]).items() if after.isdigit()}
    addresses = sorted(lines)
    if any(lines[one] > other for one, other in zip(addresses, addresses[1:])):
        sys.exit("audit: two instructions overlap")
    return lines


def read_list(text: str, item: str) -> list[tuple[str, ...]]:
    """The items of a list, each of which has to match."""
    items = [re.fullmatch(item, i) for i in text.removeprefix("[ ").removesuffix(" ]").split(", ")]
    if not all(items):
        sys.exit(f"audit: a list can't be read: {text[:80]}")
    return [i.groups() for i in items if i]


def read_ranges(text: str) -> tuple[Range, ...]:
    """A list of ranges in a certificate."""
    if text == "[]":
        return ()
    item = r"record \{ register = (\d+); from = (\d+); to = (\d+)(?:; unit = (\d+); count = (\d+))? \}"
    found = []
    for numbers in read_list(text, item):
        register, start, end, unit, count = (int(n or 0) for n in numbers)
        if max(register, count) >= len(REGISTERS) or not (start < end or (unit and start == end)):
            sys.exit("audit: a range of memory can't be read")
        found.append(Range(REGISTERS[register], start, end, unit, REGISTERS[count] if unit else ""))
    return tuple(found)


def read_rule(text: str) -> Rule | None:
    """What a number in memory has to keep to, if anything."""
    if text == "none":
        return None
    item = (
        r"some \(record \{ register = (\d+); place = (\d+); limit = (?:none|some (\d+)); step = Scale\.X([1248]); most = (\d+); "
        r"asked = (?:none|some (\d+)); rounded = (true|false) \}\)"
    )
    found = re.fullmatch(item, text)
    if not found or max(int(found[1]), int(found[6] or 0)) >= len(REGISTERS):
        sys.exit("audit: the rule about a number in memory can't be read")
    limit, asked = int(found[3]) if found[3] else None, REGISTERS[int(found[6])] if found[6] else None
    return Rule(REGISTERS[int(found[1])], int(found[2]), limit, int(found[4]), int(found[5]), asked, found[7] == "true")


def read_given(text: str) -> tuple[tuple[str, int, int], ...]:
    """The bytes that the caller says: which register points to them, how far on they are, and what they are."""
    if text == "[]":
        return ()
    found = [tuple(map(int, numbers)) for numbers in read_list(text, r"record \{ through = (\d+); place = (\d+); is = (\d+) \}")]
    if any(register >= len(REGISTERS) for register, _, _ in found):
        sys.exit("audit: the bytes that the caller says can't be read")
    return tuple((REGISTERS[register], place, value) for register, place, value in found)


def read_table(text: str, size: int) -> tuple[int, int]:
    """Where in the program the table of constants is, and how long."""
    found = re.fullmatch(r"record \{ place = (\d+); length = (\d+) \}", text)
    if not found or not int(found[2]) or int(found[1]) + int(found[2]) > size:
        sys.exit("audit: the table of constants can't be read, is empty, or isn't in the program")
    return int(found[1]), int(found[2])


def read_begins(text: str, depth: int) -> tuple[tuple[int, int], ...]:
    """What the caller leaves on the stack. The certificate counts from the bottom of the function's own part of it."""
    if text == "[]":
        return ()
    return tuple((int(place) - depth, int(value)) for place, value in read_list(text, r"byte (\d+) (\d+)"))


def read_partings(text: str, instructions: dict[int, int], covered: dict[int, int], library: Library) -> tuple[int, ...]:
    """Where two calls may part. Each has to be a conditional branch that the proof goes over."""
    places = tuple(int(place) for (place,) in read_list(text, r"(\d+)"))
    if not places or list(places) != sorted(set(places)):
        sys.exit("audit: the places where two calls may part aren't in order, or there are none")
    for place in places:
        if place not in instructions:
            sys.exit("audit: a place where two calls may part isn't an instruction that the proof goes over")
        start = function_at(place, covered)
        first = library[start][1][place - start :][:2]
        if not (0x70 <= first[0] < 0x80 or (first[0] == 0x0F and 0x80 <= first[1] < 0x90)):
            sys.exit("audit: a place where two calls may part isn't a conditional branch")
    return places


def read_parting(text: str, lines: str) -> tuple[tuple[int], tuple[int, int]]:
    """The one load where two calls may part, and what it reads: how far above the stack pointer, and how many bytes. AnTT checks
    that this instruction is the one that the program has there."""
    if not re.fullmatch(r"\d+", text):
        sys.exit("audit: the place where two calls may part can't be read")
    load = r"Inst\.Op Coding\.Vex \(Op\.Long \(Long\.Load \(x \d+\) \(Mem\.Base \(r 4\) \(pos (\d+)\)\)\)\)"
    found = re.findall(rf"\(fork {int(text)} \(line \({load}\) \d+\)", lines)
    if len(found) != 1:
        sys.exit("audit: the place where two calls may part isn't a load of 32 bytes from the stack")
    return (int(text),), (int(found[0]), 32)


def function_at(place: int, covered: dict[int, int]) -> int:
    """Where the function in the certificate that has this instruction starts."""
    return max(address for address in covered if address <= place)


def kind_of(names: set[str]) -> str:
    """Which frame a certificate has to have, by the data in it."""
    if "parting" in names:
        return "frame-once"
    if "partings" in names:
        return "frame-parting"
    if "begins" in names:
        return "frame-copies"
    if "given" in names:
        return "frame-numbers"
    return "frame-across" if "lengths" in names else "frame-state" if "exacts" in names else "frame-ranges" if "told" in names else "frame"


def audit(certificate: str, library: Library) -> tuple[Claim, dict[int, int], int]:
    """Stops at the first thing that is wrong. Gives the claim, the functions in the certificate (address to length), and how many
    of their bytes the proof goes over."""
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
    kind = kind_of(names)
    ranges, copies = kind == "frame-ranges", kind in ("frame-copies", "frame-parting", "frame-once")
    numbers = copies or kind == "frame-numbers"  # Those where AnTT works the nodes out.
    if frame != without_comments(FRAMES[kind].split("\n\n", 1)[1]).strip():
        sys.exit(f"audit: what isn't data is not as in scripts/{kind}.antt")
    if kind in ("frame-state", "frame-across") and names & {"told", "apart", "rule", "long"}:
        sys.exit("audit: there is something in the certificate that its theorem doesn't use")

    if not numbers and (names & {"layout", "stages", "seen", "table"} or any(re.fullmatch(r"c\d+", name) for name in names)):
        sys.exit("audit: there is something in the certificate that its theorem doesn't use")
    needed = {"lines", "text", "given", "reach", "told", "apart", "layout", "stages", "seen", "part", "certificate"}
    if copies:  # The names of parts of lists don't matter: without one that is used, AnTT refuses the certificate.
        needed |= {"table", "begins"} | {name for name in names if re.fullmatch(r"[sc]\d+", name)}
    if kind == "frame-parting":
        needed |= {"partings", "singles", "loads"}
    if kind == "frame-once":
        needed |= {"parting", "there", "later", "at_parting"}
    if numbers and names != needed:
        sys.exit("audit: the certificate has other definitions than its theorem uses")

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

    # AnTT compares each instruction that the proof goes over with these bytes. It doesn't mind if there are more bytes.
    instructions = read_lines(one(r"^lines = (.*?)\n\n", certificate))
    used = dict.fromkeys(covered, 0)
    for address, after in instructions.items():
        start = max((a for a in covered if a <= address), default=None)
        if start is None or not address < after <= start + covered[start]:
            sys.exit(f"audit: the instruction at {address} isn't in the bytes")
        used[start] += after - address
    if idle := [library[start][0] for start in covered if not used[start]]:
        sys.exit(f"audit: the proof doesn't go over any of {idle[0]}")

    body = one(r"^part = record \{\n(.*?)^\}\n\n", certificate)
    if numbers:  # The nodes are worked out from the layout, so both have names of their own.
        layout = one(r"^layout = (.*?)\n\n", certificate)
        body = body.replace("  layout = layout;\n", f"  layout = {layout};\n", 1).replace("  nodes = run;\n", "  nodes = nodes;\n", 1)
    part = PART.fullmatch(body)
    whole = WHOLE.fullmatch(one(r"^certificate = record \{\n(.*?)^\}\n\n", certificate))
    if not part or not whole or not all(re.fullmatch(r"part\d+", other) for other in read_tree(whole[1]).values()):
        sys.exit("audit: the part that the theorem is about can't be read")
    if not numbers:  # Where AnTT works the nodes out, the certificate proves this itself.
        followed = set()
        for name in ("part", *read_tree(whole[1]).values()):
            nodes = one(r"^  nodes = (nodes\d*);$", one(rf"^{name} = record \{{\n(.*?)^\}}\n\n", certificate))
            text = one(rf"^{nodes} = (.*?)\n\n", certificate)
            followed |= {int(plain or call) for plain, call in re.findall(r"\((?:node (\d+)|call \d+ (\d+)) ", text)}
        if instructions.keys() - followed:
            sys.exit("audit: the certificate lists an instruction that its proof doesn't go over")
    depth, span, size, start = (int(part[i]) for i in (1, 2, 3, 6))
    # Whether what is public can't be written. Two of the kinds have to say so.
    read_only = kind in ("frame", "frame-across")
    if part[4] != ("true" if read_only else "false"):
        sys.exit("audit: `frozen` is not as it has to be")
    if size != max(address + len(code) for address, (_, code) in library.items()):
        sys.exit("audit: the size of the program is another one")
    if start not in instructions:
        sys.exit("audit: the function that the theorem is about is not in the certificate")
    exits = read_tree(whole[2])
    if not exits.keys() <= library.keys():
        sys.exit("audit: the watch may end at a place that isn't the start of a function")
    if exits.keys() & covered.keys():
        sys.exit("audit: the watch may end at a function that is in the certificate")
    reach = one(r"^reach = (.*?)\n\n", certificate)
    told, apart = (read_ranges(one(rf"^{name} = (.*?)\n\n", certificate)) if ranges else None for name in ("told", "apart"))
    writes = read_ranges(read_tree(reach).get(0, "[]") if read_only or numbers else reach)
    if numbers:  # Each of these is a tree with a list for each function, and the theorem asks for the first one's.
        trees = [read_tree(one(rf"^{name} = (.*?)\n\n", certificate)) for name in ("reach", "told", "apart")]
        if any(tree.keys() - {0, *(other + 1 for other in read_tree(whole[1]))} for tree in trees):
            sys.exit("audit: there are ranges for a function that isn't there")
        told, apart = (read_ranges(tree.get(0, "[]")) for tree in trees[1:])
    if kind == "frame-state":  # Its theorem asks that nothing that it writes through a parameter is public.
        told, apart = (), writes
    if kind == "frame-across":  # So does this one, of what it calls the signature, which has to be off the stack as well.
        told, apart = (), read_ranges(one(r"^signature = (.*?)\n\n", certificate))
        writes = tuple(dict.fromkeys((*writes, *apart)))
    partings = read_partings(one(r"^partings = (.*?)\n\n", certificate), instructions, covered, library) if kind == "frame-parting" else ()
    reads = None
    if kind == "frame-once":
        partings, reads = read_parting(one(r"^parting = (.*?)\n\n", certificate), one(r"^lines = (.*?)\n\n", certificate))
        # Where the stack pointer is there, from the lowest byte of the function's own part. AnTT checks that this is so.
        known = re.match(r"known\n    \[ (?:[\w ]+, ){4}frame (\d+), ", one(r"^at_parting = (.*?)\n\n", certificate))
        if not known or int(known[1]) + sum(reads) > depth:
            sys.exit("audit: what the load reads isn't in the function's own part of the stack, below the return address")
    claim = Claim(
        entry=library[start][0],
        public=tuple(name for name, label in zip(REGISTERS, part[7].split(", ")) if label == "public"),
        below=depth,
        above=span - depth,
        writes=writes,
        exits=tuple(library[address][0] for address in exits),
        arguments=tuple(i for i, label in enumerate((part[8] or "").split(", ")) if label == "true"),
        tilt=depth % 64 if part[5] == "true" else None,
        told=told,
        apart=apart,
        rule=read_rule(one(r"^rule = (.*?)\n\n", certificate)) if ranges else None,
        read_only=read_only,
        numbers=tuple((name, int(label[7:])) for name, label in zip(REGISTERS, part[7].split(", ")) if label.startswith("number ")),
        given=read_given(one(r"^given = (.*?)\n\n", certificate)) if numbers else (),
        bitwise=numbers,
        table=read_table(one(r"^table = (.*?)\n\n", certificate), size) if copies else None,
        begins=read_begins(one(r"^begins = (.*?)\n\n", certificate), depth) if copies else (),
        partings=partings,
        reads=reads,
    )
    can_be_met(claim, size)
    return claim, covered, sum(used.values())


def can_be_met(claim: Claim, size: int) -> None:
    """Refuses a claim about ranges that contradict each other. The theorem would say nothing, or next to it. The program has this size."""
    told, apart = claim.told or (), claim.apart or ()
    # Programs lie below 2^47. Without a limit, ranges could leave no room in memory for the stack, or for themselves.
    if claim.below + claim.above > 2**47:
        sys.exit("audit: the function's part of the stack is larger than the memory of a program")
    if claim.tilt is not None and claim.tilt % 16 != 8:
        sys.exit("audit: no caller that keeps to the calling convention has its stack pointer there")
    if claim.above < 8:
        sys.exit("audit: the return address is not in the function's own part of the stack")
    for r in (*claim.writes, *told, *apart):
        if r.register not in (*claim.public, "rsp") or (r.count and r.count not in claim.public):
            sys.exit("audit: a range goes by a register that may differ between the calls")
        if r.end + r.unit > 2**47:
            sys.exit("audit: a range goes further than the memory of a program")
    # What is public, what may not be, the stack and the program all lie apart from each other, so there has to be room for them all.
    # So do what is public, the stack, the program and what is written.
    room = 2**47 - size - claim.below - claim.above - sum(r.end + r.unit - r.start for r in told)
    if any(sum(r.end + r.unit - r.start for r in others) > room for others in (claim.writes, apart)):
        sys.exit("audit: the ranges don't all fit into the memory of a program")
    # Rattle keeps addresses in r14 and r15.
    pointers = {"rsp", "r14", "r15", *(r.register for r in (*claim.writes, *told, *apart)), *([claim.rule.register] if claim.rule else [])}
    if any(r.count in pointers for r in (*claim.writes, *told, *apart)):
        sys.exit("audit: a range is as long as an address says, which is more than a caller can meet")
    if any(r.register == "rsp" and r.start < claim.above for r in (*claim.writes, *told)):
        sys.exit("audit: no caller can meet this: bytes of the function's own part of the stack have to be off it")
    # Ranges whose length depends on a register are compared as if it held 1, as a claim about calls of length 0 alone is of
    # no use. An overlap that starts further on only limits the length, and `describe` says that they may not overlap.
    if any(a.register == b.register and a.start < b.end + b.unit and b.start < a.end + a.unit for a in told for b in apart):
        sys.exit("audit: some bytes have to be public, and may not be: at best a call of length 0 meets this")
    if claim.numbers and claim.bitwise is False:
        sys.exit("audit: a register has to hold one number, which this kind of theorem doesn't speak of")
    if any(number >= 2**64 for _, number in claim.numbers) or any(name in pointers for name, _ in claim.numbers):
        sys.exit("audit: no caller can meet this: a register has to hold a number that it can't")
    if len({(register, place) for register, place, _ in claim.given}) != len(claim.given) or any(value > 255 for _, _, value in claim.given):
        sys.exit("audit: no caller can meet this: a byte has to be two things at once, or more than 255")
    if any(register in ("rsp", "r14", "r15") for register, _, _ in claim.given):
        sys.exit("audit: a byte that the caller has to speak for is at an address that isn't the caller's to choose")
    if not all(any(r.register == register and r.start <= place < r.end for r in told) for register, place, _ in claim.given):
        sys.exit("audit: a byte that the caller has to speak for isn't said to be public")
    # Below the return address nothing is the caller's, and above its own part of the stack the theorem looks at nothing.
    if any(not 8 <= place < claim.above or value > 255 for place, value in claim.begins) or len(dict(claim.begins)) != len(claim.begins):
        sys.exit("audit: no caller can meet this: what it has to leave on the stack isn't in a parameter, isn't a byte, or is two things at once")
    if not claim.rule:
        return
    # The number and its limit are public, and don't overlap. So 0 keeps to the rule, with `most`, the step or 8 for the limit. What
    # is asked for on top can be 0 too. That it isn't an address is only known of the registers above, so `describe` says it.
    register, place, limit, step, most, asked, rounded = claim.rule
    places = [place] if limit is None else [place, limit]
    if register not in claim.public:
        sys.exit("audit: a number in memory is found by a register that may differ between the calls")
    if asked and asked not in claim.public:
        sys.exit("audit: how much room there has to be goes by a register that may differ between the calls")
    if asked in pointers:
        sys.exit("audit: there has to be as much room as an address says, which is more than a caller can meet")
    if not all(any(r.register == register and r.start <= at and at + 4 <= r.end for r in told) for at in places):
        sys.exit("audit: a number in memory that has to keep to a rule isn't said to be public")
    if limit is not None and abs(place - limit) < 4:
        sys.exit("audit: a number in memory and its limit overlap")
    least = 8 if rounded else step  # The step is 1, 2, 4 or 8.
    if not least <= most < 2**32 or (limit is None and most % least):
        sys.exit("audit: no number can keep to the rule about a number in memory")


def in_words(ranges: tuple[Range, ...]) -> str:
    def one_range(r: Range) -> str:
        if not r.unit:
            return f"{f'byte {r.start}' if r.end == r.start + 1 else f'bytes {r.start} to {r.end - 1}'} from {r.register}"
        first = f"{r.end - r.start} bytes and " if r.end > r.start else ""
        return f"{first}{r.unit} bytes for each of {r.count}, from {f'{r.register} + {r.start}' if r.start else r.register}"

    return ", and ".join(one_range(r) for r in ranges) or "nothing"


def describe(claim: Claim, covered: dict[int, int], used: int, library: Library) -> str:
    """The claim in words."""
    public = [*claim.public, *(f"parameter {i + 1} on the stack" for i in claim.arguments)]
    exits = "".join(f", or at {name}" + NOTES.get(name, "") for name in claim.exits)
    lines = [
        claim.entry,
        f"  the certificate has the bytes of {len(covered)} function{'s' * (len(covered) > 1)} of the program, {sum(covered.values())} in all",
        f"  taken to be the same in both calls: {', '.join(public)}",
        "    (and the stack pointer, the rights to memory, and the return address, which isn't in this code. r14 and r15 are Rattle's own.)",
        "  may be secret: everything else",
        f"  its own part of the stack: from {claim.below} bytes below the stack pointer on entry to {claim.above} above",
        f"  has to be off that part: {in_words(claim.writes)}",
        f"  the watch ends: on return{exits}{(', or, in the first two theorems, where the two part' if claim.reads else ', or where the two part') if claim.partings else ''}",
    ]
    if claim.told is not None and claim.apart is not None:
        lines.insert(4, f"  in memory, has to be public, and off its own part of the stack: {in_words(claim.told)}")
        lines.insert(5, f"  may not be public, as secrets are stored there: {in_words(claim.apart)}")
        if claim.told:
            table = ", nor one where secrets are stored over the table" if claim.table else ""
            limits = ", and that can limit how long they may be" if any(r.unit for r in (*claim.told, *claim.apart)) else ""
            lines.insert(6, f"    (so a call where these overlap isn't covered{limits}{table})")
        elif claim.table and claim.apart:
            lines.insert(6, "    (so a call where these overlap the table isn't covered)")
    if claim.given:
        same = ", ".join(f"{value} at {register} + {place}" for register, place, value in claim.given)
        lines.insert(5, f"    (and of these bytes, the caller has to see to it that they are {same})")
    if claim.numbers:
        lines.insert(4, "    (each of these has to be a length, or another number that isn't an address, or no caller can meet this)")
        lines.insert(4, f"  when it is called, has to hold this number: {', '.join(f'{name} {number}' for name, number in claim.numbers)}")
    if claim.begins:
        left = ", ".join(f"{value} at rsp + {place}" for place, value in claim.begins)
        lines.insert(4, f"  when it is called, has to be on the stack: {left}")
    if claim.table:
        start, length = claim.table
        lines.insert(4, f"  has to be the same in both calls, as it is if nothing writes there: bytes {start} to {start + length - 1} of the program")
        lines.append("  each address in memory holds a byte (Rattle's model of the processor has numbers there, and doesn't say so)")
    if claim.bitwise:
        lines.append("  andps, andnps and orps are taken to be steady as well, which aren't on Intel's list")
    if claim.read_only:
        lines.insert(5, "  anything else in memory that is taken to be the same: only what can't be written")
    for count in sorted({r.count for r in (*claim.writes, *(claim.told or ()), *(claim.apart or ())) if r.count}):
        lines.append(f"  {count} has to be a length, and not an address, or no caller can meet this")
    if claim.rule:
        register, place, limit, step, most, asked, rounded = claim.rule
        number = f"  when it is called, the number in the 4 bytes at {register} + {place} has to be below"
        if limit is None:
            lines.insert(7, f"{number} {most}")
        else:
            lines.insert(7, f"{number} the one at {register} + {limit}, and that at most {most}")
        if asked:
            lines.insert(8, f"    and with {asked} added to it, still at most {most if limit is None else 'that one'}")
            lines.insert(9, f"    (so {asked} has to be a length, and not an address)")
        if step > 1:
            lines.insert(8, f"    ({'it has' if limit is None else 'both have'} to be a multiple of {step})")
        if rounded and limit is not None and step < 8:
            lines.insert(8, "    (that one has to be a multiple of 8)")
    if used < (whole := sum(covered.values())):
        lines.insert(2, f"    (as the proof shows, neither call comes to {whole - used} of these bytes before the watch ends)")
    for place in claim.partings:
        start = function_at(place, covered)
        what = "load" if claim.reads else "branch"
        lines.append(f"  THE TWO MAY PART at the {what} at {place}, {place - start} bytes into {library[start][0]}:")
    if claim.reads:
        above, size = claim.reads
        lines.append(f"    it reads the {size} bytes that begin {above} above where the stack pointer is at that instruction, in the function's own part of")
        lines.append("    the stack, and no call comes to it twice. What these bytes are may show from then on, and of all else that may be secret")
        lines.append("    nothing does: once these are the same in both, the two look the same to the end. That is proved of Rattle's simpler model of the")
        lines.append("    processor only. Of the detailed one, nothing is said after the two part. Whether these bytes may show is for you to judge")
    elif claim.partings:
        it = "one of them" if len(claim.partings) > 1 else "it"
        lines.append(f"    they look the same up to the first time that {it} goes different ways, and after that nothing is said, whatever is above. If it is")
        lines.append("    in a loop, it is asked many times. Whether it may show what it goes by is for you to judge")
    lines.append("  and as always: its part of the stack and these ranges lie within memory, and the program below 2^47")
    if claim.tilt is not None:
        lines.append(f"  only for calls where the stack pointer leaves {claim.tilt} when divided by 64")
    return "\n".join(lines)


def main() -> None:
    page = (ROOT / "docs/PROOF.md").read_text()
    for name, (theorem, heading) in STATEMENTS.items():
        section = one(rf"^{heading}\n(.*?)(?=^##|\Z)", page)
        for statement in (theorem, "on_the_processor", *(["only_the_exception"] if name == "frame-once" else [])):
            if f"```\n{one(rf'^(pub {statement} : .*?)\n{statement}\b', FRAMES[name])}\n```\n" not in section:
                sys.exit(f"audit: `{statement}` of scripts/{name}.antt doesn't read as it does in docs/PROOF.md")

    if len(sys.argv) == 2:
        sys.exit("usage: scripts/audit.py [PROGRAM CERTIFICATE...]")
    if len(sys.argv) > 2:
        library = functions(Path(sys.argv[1]).read_bytes())
        for name in sys.argv[2:]:
            print(describe(*audit(read(Path(name)), library), library))
        return

    libraries = {program: functions((ROOT / program).read_bytes()) for program in PROGRAMS.values()}
    everything: set[tuple[str, int]] = set()
    for name, expected in CLAIMS.items():
        library = libraries[PROGRAMS[name]]
        claim, covered, used = audit(read(ROOT / f"proof/src/{name}.antt"), library)
        if claim != expected:
            sys.exit(f"audit: {name} doesn't claim what it should, but this:\n{describe(claim, covered, used, library)}")
        everything |= {(PROGRAMS[name], address) for address in covered}
        print(describe(claim, covered, used, library))
    print(f"Together {len(everything)} functions, {sum(len(libraries[program][address][1]) for program, address in everything)} bytes.")


if __name__ == "__main__":
    main()
