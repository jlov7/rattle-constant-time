#!/usr/bin/env python3
"""Checks the three steps of X25519MLKEM768 inside a finished program. Run scripts/setup.sh first.

A certificate is about the bytes of a library that was compiled on its own. In a program, the same functions lie elsewhere, and the
compiler may have put some into others. finished/program.elf is rattle-x25519mlkem768's own command-line program. This script

1. moves the certificates for the client's two steps to where the functions are in that program, where they have the same instructions,
2. takes the ones for the server's step from finished/, as the compiler put another function into that one there,
3. checks that each has the bytes of the program, and claims what the one for the library does,
4. has AnTT check them all, and refuse some false ones.

Nothing rests on the moving: AnTT and scripts/audit.py go over what comes out as over any other certificate.

usage: scripts/finished.py
       scripts/finished.py PROGRAM FOLDER    moves what it can of the certificates for ML-KEM and X25519MLKEM768 to another program,
                                             and writes them to a folder. Then check them with scripts/verify.py.
"""
import hashlib
import re
import shlex
import struct
import sys
import tempfile
import time
from pathlib import Path

import audit
import verify

ROOT = audit.ROOT
TILTS = (8, 24, 40, 56)
STEPS = {"ClientKeys": "the client's key pair", "Server": "the server's reply", "Client": "the client's last step"}
# The program that the README and docs/PROOF.md speak of.
SHA256 = "f78f8007291478c88d48ac9bf54b8e184f4a64b8a6a35ecc2049c77c7d67b5ba"
# Where the three start in it.
KEYS, SERVER, CLIENT = 128960, 130176, 132192
# Where the server asks whether what X25519 gives is all zeros. The function that has this branch in the library is in another one here.
ALL_ZEROS = SERVER + 485
# How far down the stack the server's step goes there, with the other function in it.
SERVER_DEPTHS = {8: 44808, 24: 44824, 40: 44776, 56: 44792}
# What is false, where, the change, and the declaration that AnTT then has to refuse.
FALSE = [
    ("Server8", SERVER, verify.FIRST_BYTE),
    ("Server8", SERVER, ("two calls look the same whatever X25519 gives", r"^  places = partings;$", "  places = [];", "carried")),
    ("Client8", CLIENT, ("two calls look the same though a number in one key is too large", r"^  places = partings;$", "  places = [ 132886 ];", "carried")),
    ("ClientKeys8", KEYS, ("two calls look the same whatever the public seed is", r"^extra = parting_at the_place$", "extra = parting_at []", "carried")),
]


class CannotMove(Exception):
    pass


def loaded(elf: bytes) -> list[tuple[int, bytes]]:
    """What a loader puts in memory from the file: where, and the bytes."""
    start, (size, count) = struct.unpack_from("<Q", elf, 32)[0], struct.unpack_from("<HH", elf, 54)
    parts = [struct.unpack_from("<IIQQQQQQ", elf, start + i * size) for i in range(count)]
    return [(part[3], elf[part[2] : part[2] + part[5]]) for part in parts if part[0] == 1]  # PT_LOAD


class Move:
    """From places in one program to the places of the same things in another."""

    def __init__(self, old: bytes, new: bytes) -> None:
        self.bytes, self.new_bytes = old, new
        self.old, self.new = audit.functions(old), audit.functions(new)

    def function(self, place: int) -> tuple[int, int]:
        """Where the function around a place starts, in each program. It has to be there once, by its name and length."""
        start = max(at for at in self.old if at <= place)
        name, code = self.old[start]
        if place > start + len(code):
            raise CannotMove(f"{place} isn't in a function")
        found = [at for at, (other, body) in self.new.items() if other == name and len(body) == len(code)]
        if len(found) != 1:
            raise CannotMove(f"{name} isn't there, or has another length")
        return start, found[0]

    def __call__(self, place: int) -> int:
        old, new = self.function(place)
        return new + place - old

    def table(self, place: int, length: int) -> int:
        """Constants are found by what they are."""
        constants = next(part[place - at : place - at + length] for at, part in loaded(self.bytes) if at <= place < at + len(part))
        found = [at + match.start() for at, part in loaded(self.new_bytes) for match in re.finditer(re.escape(constants), part)]
        if len(found) != 1:
            raise CannotMove("the table of constants isn't there once")
        return found[0]


def tree(items: list[tuple[int, str]], pad: str = "  ") -> str:
    if not items:
        return "leaf"
    middle = len(items) // 2
    key, value = items[middle]
    if len(items) == 1:
        return f"(fork {key} {value} leaf leaf)"
    sides = (f"\n{pad} {tree(side, pad + ' ')}" for side in (items[:middle], items[middle + 1 :]))
    return f"(fork {key} {value}{''.join(sides)})"


def moved(certificate: str, move: Move) -> str:
    """The certificate with each place in the code moved, and with the bytes that the new program has there."""

    def line(match: re.Match[str]) -> tuple[int, str]:
        place, instruction, after = int(match[1]), match[2], int(match[3])
        start, new = move.function(place)
        end = new + after - start

        def distance(found: re.Match[str]) -> str:
            # How far a jump goes, or how far away a constant is, are the last bytes of the instruction.
            wide = 1 if "Short" in found[1] else 4
            by = int.from_bytes(move.new[new][1][after - start - wide : after - start], "little", signed=True)
            return f"{found[1]}{f'pos {by}' if by >= 0 else f'negsuc {-by - 1}'}"

        instruction = re.sub(r"(Rel\.\w+ \(|Inst\.Call \(|Rip \([rx] \d+\) \()(?:pos|negsuc) \d+", distance, instruction)
        return new + place - start, f"(line ({instruction}) {end})"

    def field(name: str) -> str:
        return audit.one(rf"^{name} = (.*?)\n\n", certificate)

    def renumbered(pattern: str, text: str) -> str:
        return re.sub(pattern, lambda match: match[1] + str(move(int(match[2]))), text, flags=re.M)

    lines = sorted(line(match) for match in re.finditer(r"fork (\d+) \(line \((.*)\) (\d+)\)(?=\n| leaf)", field("lines")))
    if len(lines) != field("lines").count("fork "):
        raise CannotMove("the instructions can't be read")
    text = []
    for start, (_, code) in sorted(move.new.items()):
        used = [place for place, _ in lines if start <= place < start + len(code)]
        if not used:
            continue
        # In pieces of 48 bytes or a little more, as in the certificates here.
        cuts = [start]
        for place in used:
            if place - cuts[-1] >= 48:
                cuts.append(place)
        for cut, after in zip(cuts, [*cuts[1:], start + len(code)]):
            text.append((cut, f"[ {', '.join(map(str, code[cut - start : after - start]))} ]"))
    seen = sorted((move(int(match[1])), match[2]) for match in re.finditer(r"fork (\d+) (\(b [^)]*\))", field("seen")))
    exits = audit.one(r"^  exits = (.*?);\n", certificate)
    ends = sorted((move(int(place)), "tt") for place in re.findall(r"fork (\d+) tt", exits))
    old_table = re.search(r"^table = record \{ place = (\d+); length = (\d+) \}$", certificate, re.M)

    out = certificate
    for name, new in (("lines", tree(lines)), ("text", tree(text)), ("seen", tree(seen))):
        out = out.replace(f"\n{name} = {field(name)}\n", f"\n{name} = {new}\n")
    out = out.replace(f"  exits = {exits};", f"  exits = {tree(ends)};")
    if old_table:
        out = out.replace(old_table[0], f"table = record {{ place = {move.table(int(old_table[1]), int(old_table[2]))}; length = {old_table[2]} }}")
    out = renumbered(r"(\bcode )(\d+)", out)
    out = renumbered(r"^((?:stages =| ) stage \d+ )(\d+)", out)
    out = renumbered(r"^(  start = )(\d+)", out)
    out = re.sub(r"^(partings? = )(.*)$", lambda match: match[1] + re.sub(r"\d+", lambda n: str(move(int(n[0]))), match[2]), out, flags=re.M)
    size = max(at + len(code) for at, (_, code) in move.new.items())
    return re.sub(r"^(layout = record .* size = )\d+", rf"\g<1>{size}", out, flags=re.M)


def move_others(program: Path, folder: Path) -> None:
    """Moves what it can to another program."""
    if not program.is_file():
        sys.exit(f"finished: there is no file {program}")
    try:
        move = Move((ROOT / "mlkem/library.elf").read_bytes(), program.read_bytes())
    except (struct.error, IndexError):
        sys.exit(f"finished: {program} can't be read")
    folder.mkdir(parents=True, exist_ok=True)
    written = []
    for name in (name for name, library in audit.PROGRAMS.items() if library == "mlkem/library.elf"):
        try:
            text = moved(audit.read(ROOT / f"proof/src/{name}.antt"), move)
        except CannotMove as why:
            print(f"{name}: not moved, as {why}")
            continue
        written.append(folder / f"{name}.antt")
        written[-1].write_text(text)
        print(f"{name}: written")
    if not written:
        sys.exit("finished: nothing could be moved")
    print("These are only candidates. This checks them:")
    print(shlex.join(["scripts/verify.py", str(program), *map(str, written)]))


def check_ours() -> None:
    start = time.time()
    program = (ROOT / "finished/program.elf").read_bytes()
    verify.expect(hashlib.sha256(program).hexdigest() == SHA256, "finished/program.elf is the program that the README speaks of")
    functions, move = audit.functions(program), Move((ROOT / "mlkem/library.elf").read_bytes(), program)
    with tempfile.TemporaryDirectory(dir=ROOT / "deps", prefix="finished-") as folder:
        # The library's certificates have the same names, so what the checks read is this folder.
        project = verify.scratch_project(Path(folder) / "proof")
        (project / "src/Lib.antt").write_text("".join(f"pub mod {step}{tilt}\n" for step in STEPS for tilt in TILTS))
        for step in STEPS:
            for tilt in TILTS:
                name = f"{step}{tilt}"
                text = audit.read(ROOT / f"finished/{name}.antt") if step == "Server" else moved(audit.read(ROOT / f"proof/src/{name}.antt"), move)
                (project / f"src/{name}.antt").write_text(text)
                published = audit.CLAIMS[name]
                expected = published._replace(
                    table=(move.table(*published.table), published.table[1]),
                    partings=(ALL_ZEROS,) if step == "Server" else tuple(map(move, published.partings)),
                    below=SERVER_DEPTHS[tilt] if step == "Server" else published.below,
                )
                verify.expect(audit.audit(text, functions)[0] == expected, f"{name}: has the bytes of the program, and claims what the one for the library does")
        for step, what in STEPS.items():
            for tilt in TILTS:
                accepted, said = verify.check(project, f"{step}{tilt}")
                verify.expect(accepted, f"proved: {what}, inside the program, where the stack pointer leaves {tilt}", said[:2000])
                clean, report = verify.assumes_nothing(project, f"{step}{tilt}")
                verify.expect(clean, verify.NOTHING, report)
        for number, (name, first, claim) in enumerate(FALSE):
            other = verify.scratch_project(Path(folder) / f"false-{number}")
            for result in verify.refuses(other, name, first, STEPS[name[:-1]], claim, project):
                verify.expect(*result)
    print(f"All as claimed, in {time.time() - start:.0f} seconds.")


def main() -> None:
    if len(sys.argv) == 3:
        return move_others(Path(sys.argv[1]), Path(sys.argv[2]))
    if len(sys.argv) != 1:
        sys.exit("usage: scripts/finished.py [PROGRAM FOLDER]")
    if not verify.ANTT.exists():
        sys.exit("finished: AnTT isn't built yet. Run scripts/setup.sh first.")
    check_ours()


if __name__ == "__main__":
    main()
