#!/usr/bin/env python3
"""Checks that ML-KEM and X25519MLKEM768 do without the assumption about `andps`, `andnps` and `orps`, if Rattle's compiler
is changed to write `pand`, `pandn` and `por` in their place. Run scripts/setup.sh first.

steady/compiler.patch is the change, to the compiler and to Rattle's model of the processor. steady/library.elf is what the
changed compiler makes of the source of mlkem/library.elf. This script

1. checks that the two programs differ only in those instructions and `xorps`, and in the build ID,
2. applies the patch to a copy of Rattle, and checks which bytes the changed model has for them,
3. puts the bytes of the new program in the certificates, and checks that they claim what they did,
4. has AnTT check all of it against the changed model, and refuse the bytes of the old program there.

It doesn't build the compiler. The patch changes what the theorems are about, so it is for you to read, all of it.

usage: scripts/steady.py
"""
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path

import audit
import verify

ROOT = verify.ROOT
NAMES = [name for name, program in audit.PROGRAMS.items() if program == "mlkem/library.elf"]
# The operations that the patch gives other bytes, with the last byte of the opcode before and after. The new ones have a prefix.
OPERATIONS = {"Andps": (0x54, 0xDB), "Andnps": (0x55, 0xDF), "Orps": (0x56, 0xEB), "Xorps": (0x57, 0xEF)}
X86 = "rattle/compiler/backend/x86"
REFINEMENT = "rattle/compiler/backend/refinement/assembly"
PATCHED = [
    "rattle/logic/assembly/src/Forms.antt",
    f"{X86}/encode/parts/specs/Lanes.antt",
    f"{X86}/encode/src/lanes.rt",
    f"{X86}/inst/specs/Instr.antt",
    f"{X86}/inst/specs/Packed.antt",
    f"{X86}/theory/laws/specs/Lemmas/Packed.antt",
    f"{X86}/theory/performs/lemmas/Vectors/Lanes.antt",
    f"{REFINEMENT}/specs/Direct.antt",
    f"{REFINEMENT}/lemmas/Direct/Integers.antt",
]
EXAMPLES = [name for name in verify.MODULES if name.startswith(("MlKem", "Server", "Client"))]


def compare(old: bytes, new: bytes) -> int:
    """How many instructions differ. Each has to be one of the operations, in the encoding with VEX. The build ID may differ too."""
    note = old.index(b"\x04\0\0\0\x08\0\0\0\x03\0\0\0GNU\0") + 16
    functions = audit.functions(old)
    if len(old) != len(new) or {a: (n, len(b)) for a, (n, b) in functions.items()} != {a: (n, len(b)) for a, (n, b) in audit.functions(new).items()}:
        sys.exit("steady: the two programs don't have the same functions")
    differ = [i for i, (one, other) in enumerate(zip(old, new)) if one != other and not note <= i < note + 8]
    codes = set(OPERATIONS.values())
    # The last bits of the byte before the opcode are the prefix: 0 for none, 1 for 66.
    for prefix, opcode in zip(differ[::2], differ[1::2]):
        start = prefix - 1 if old[prefix - 1] == 0xC5 else prefix - 2
        vex = old[start] == (0xC5 if start == prefix - 1 else 0xC4)
        if not vex or opcode != prefix + 1 or old[prefix] & 3 or new[prefix] != old[prefix] | 1 or (old[opcode], new[opcode]) not in codes:
            sys.exit(f"steady: the programs differ in another way at byte {prefix}")
    if len(differ) % 2:
        sys.exit("steady: the programs differ in another way")
    return len(differ) // 2


def swapped(certificate: str, old: audit.Library, new: audit.Library) -> str:
    """A certificate with the bytes of the new program. Each piece of it has to have those of the old one."""

    def piece(match: re.Match[str]) -> str:
        address, code = int(match[2]), bytes(map(int, match[3].split(", ")))
        start = max(a for a in old if a <= address)
        place = slice(address - start, address - start + len(code))
        if old[start][1][place] != code or old[start][0] != new[start][0] or len(old[start][1]) != len(new[start][1]):
            sys.exit(f"steady: the bytes at {address} aren't those of mlkem/library.elf")
        return f"{match[1]}{address} [ {', '.join(map(str, new[start][1][place]))} ]"

    text = audit.one(r"^text = (.*?)\n\n", certificate)
    changed, count = re.subn(r"((?:fork|leaf) )(\d+) \[ ([\d, ]+) \]", piece, text)
    if count != text.count("[") or certificate.count(text) != 1:
        sys.exit("steady: a certificate's bytes can't be read")
    return certificate.replace(text, changed)


def lay_out(folder: Path) -> Path:
    """A copy of the proof here, on a copy of Rattle with the patch."""
    rattle = folder / "deps/rattle"
    shutil.copytree(ROOT / "deps/rattle", rattle, symlinks=True, ignore=shutil.ignore_patterns(".git", "target"))
    patch = ROOT / "steady/compiler.patch"
    text = patch.read_text()
    headers = [line for name in PATCHED for line in (f"--- a/{name}", f"+++ b/{name}")]
    if re.findall(r"^(?:---|\+\+\+) .*$", text, re.M) != headers or re.search(r"^[^ +@-]", text, re.M):
        sys.exit("steady: the patch changes other files")
    # Only if it fits exactly, and without questions.
    done = subprocess.run(["patch", "-s", "-N", "-t", "-F0", "-p1", "-i", patch], cwd=rattle, capture_output=True, text=True)
    if done.returncode:
        sys.exit(f"steady: the patch doesn't apply\n{done.stdout}{done.stderr}")
    # The policy goes by the names of the operations, so what it allows depends on these lines.
    model = (rattle / X86 / "encode/parts/specs/Lanes.antt").read_text()
    for name, (_, opcode) in OPERATIONS.items():
        for line in (f"packed_prefix PackedOp.{name} = Prefix.P66", f"packed_opcode PackedOp.{name} = 0x0f{opcode:02x}"):
            if re.findall(rf"^{line.split(' =')[0]} .*$", model, re.M) != [line]:
                sys.exit(f"steady: the changed model has other bytes for {name}")
    shutil.copytree(ROOT / "proof", folder / "proof")
    return folder / "proof"


def main() -> None:
    if not verify.ANTT.exists():
        sys.exit("steady: AnTT isn't built yet. Run scripts/setup.sh first.")
    start = time.time()
    programs = [(ROOT / name).read_bytes() for name in ("mlkem/library.elf", "steady/library.elf")]
    verify.expect(compare(*programs) == 296, "the programs differ in 296 instructions, all of the four operations, and in the build ID")
    old, new = map(audit.functions, programs)
    with tempfile.TemporaryDirectory(dir=ROOT / "deps", prefix="steady-") as folder:
        proof = lay_out(Path(folder))
        verify.expect(True, "the patch applies, and the changed model has the bytes of `pand`, `pandn`, `por` and `pxor`")
        for name in NAMES:
            path = proof / f"src/{name}.antt"
            path.write_text(swapped(audit.read(path), old, new))
            claim = audit.audit(audit.read(path), new)[0]
            verify.expect(claim == audit.CLAIMS[name], f"{name}: has the bytes of the new program, and claims what it did")

        verify.PROOF = proof
        former = verify.scratch_project(Path(folder) / "former")
        (former / "src/Certificate.antt").write_text(audit.read(ROOT / "proof/src/ClientKeys8.antt"))

        def refused() -> list[verify.Result]:
            accepted, said = verify.check(former, "Certificate", "ClientKeys8")
            right = not accepted and re.search(r"TypeMismatch: in `as_compiled`", said) is not None
            return [(right, "refused: the bytes of the old program", said[:2000])]

        jobs = [partial(verify.proved, name, *verify.MODULES[name]) for name in EXAMPLES] + [refused]
        pool = ThreadPoolExecutor(verify.AT_ONCE)
        try:
            for results in pool.map(lambda job: job(), jobs):
                for result in results:
                    verify.expect(*result)
        finally:
            pool.shutdown(cancel_futures=True)
    print(f"All as claimed, in {time.time() - start:.0f} seconds.")


if __name__ == "__main__":
    main()
