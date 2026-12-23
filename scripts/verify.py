#!/usr/bin/env python3
"""Runs the checks that the README shows. Run scripts/setup.sh first.

1. The bytes in the certificates are those of the compiled programs.
2. AnTT accepts the proofs, and they assume nothing.
3. AnTT refuses each certificate when one thing in it is made false, in several ways, so an acceptance means something.

usage: scripts/verify.py
       scripts/verify.py PROGRAM CERTIFICATE...    checks others, such as search/find.mjs writes: only 1 and 2, and it says
                                                   what each claims
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROOF = ROOT / "proof"
ANTT = Path(os.environ.get("ANTT", ROOT / "deps/rattle/antt/target/release/antt"))
STEPS = ("--step-limit", "1000000000")

# What is checked, and the theorem in it that matters.
MODULES = {
    "X25519": ("on_the_processor", "X25519 key agreement is constant-time"),
    "PublicKey": ("on_the_processor", "making a public key is constant-time"),
    "Example": ("is_needed", "a small example, and why the condition on the result is needed"),
    "ExtractLanes": ("on_the_processor", "a step of writing out SHA-3's result is constant-time"),
    "ExtractLanesExample": ("state_shows", "runs of it, and why its result can't go over public data"),
    "AppendLanes": ("on_the_processor", "a step of taking a message into SHA-3 is constant-time"),
    "AppendLanesExample": ("message_shows", "runs of it, and why it has to know how full the state can be"),
    "AppendByte": ("on_the_processor", "taking in a single byte is constant-time"),
    "AppendByteExample": ("theorem_applies", "a run of that"),
    "AppendBytes": ("on_the_processor", "taking in any number of bytes that there is room for is constant-time"),
    "AppendBytesExample": ("message_shows", "runs of that, and why there has to be room"),
    "Append": ("on_the_processor", "taking a whole message into SHA-3 is constant-time"),
    "AppendReturned": ("same_again", "after a call that takes a message in, another can follow"),
    "AppendExample": ("message_shows_too_wide", "runs of taking in a whole message, and why each part of its condition is needed"),
    "Hash": ("on_the_processor", "SHA3-256 of a whole message is constant-time"),
    "HashExample": ("theorem_applies", "any two messages of one length meet its conditions, and runs of it that return"),
}
# A change to a certificate, and the declaration that AnTT then has to refuse.
FIRST_BYTE = ("the code has another first byte", r"(\(fork START \[ )(\d+)", lambda m: f"{m[1]}{int(m[2]) ^ 1}", "as_compiled")
X25519 = [
    FIRST_BYTE,
    ("it writes 31 bytes, not 32", r"(\(fork 0 \[ record \{ register = 7; from = 0; to = )32", r"\g<1>31", "pointed"),
    ("the secret key's address may differ too", r"(?s)(^part = record .*?parameters = \[ (?:\w+, ){6})public", r"\1secret", "accepted"),
]
OUTPUT = [
    FIRST_BYTE,
    ("only half of its place in the state is public", r"(^told = .*?to = )208", r"\g<1>204", "ranged"),
    ("secrets may go over what is public", r"^apart = .*$", "apart = []", "ranged"),
    ("the length may differ too", r"(?s)(^part = record .*?parameters = \[ (?:\w+, ){1})public", r"\1secret", "accepted"),
]
INPUT = [
    FIRST_BYTE,
    ("the state may hold 208 bytes, not 200", r"(^rule = .*?most = )200", r"\g<1>208", "ranged"),
    ("nothing is said of how full the state is", r"^rule = .*$", "rule = none", "ranged"),
    ("how full the state is may be secret", r"(^told = .*?to = )208", r"\g<1>204", "ranged"),
]
ONE_BYTE = [FIRST_BYTE, ("the state may hold 201 bytes, not 200", r"(^rule = .*?most = )200", r"\g<1>201", "ranged")]
BYTES = [
    FIRST_BYTE,
    ("the state may hold 201 bytes, not 200", r"(^rule = .*?most = )200", r"\g<1>201", "ranged"),
    ("nothing is said of how much room there is", r"(^rule = .*?asked = )some 2", r"\g<1>none", "ranged"),
    ("the length may differ too", r"(?s)(^part = record .*?parameters = \[ (?:\w+, ){2})public", r"\1secret", "accepted"),
]
WHOLE = [
    FIRST_BYTE,
    ("the state may hold 208 bytes, not 200", r"(^rule = .*?most = )200", r"\g<1>208", "ranged"),
    ("the block size may be any number up to 200", r"(^rule = .*?rounded = )true", r"\g<1>false", "ranged"),
    ("the length may differ too", r"(?s)(^part = record .*?parameters = \[ (?:\w+, ){2})public", r"\1secret", "accepted"),
]
HASH = [
    FIRST_BYTE,
    ("it writes 31 bytes, not 32", r"(^reach = .*?to = )32", r"\g<1>31", "within"),
    ("it makes a state with blocks of 144 bytes, not 136", r"(^home_of_state = .*?top = )136", r"\g<1>144", "within"),
    ("the length may differ too", r"(?s)(^part = record .*?parameters = \[ (?:\w+, ){6})public", r"\1secret", "accepted"),
]
# The certificates: where the code starts, a name for the lines below, and what is false about each.
CERTIFICATES = {
    "X25519": (45568, "key agreement", X25519),
    "PublicKey": (45504, "public key", X25519),
    "ExtractLanes": (16544, "SHA-3 output", OUTPUT),
    "AppendLanes": (15472, "SHA-3 input", INPUT),
    "AppendByte": (18272, "SHA-3 input, one byte", ONE_BYTE),
    "AppendBytes": (18592, "SHA-3 input, bytes", BYTES),
    "Append": (14608, "SHA-3 input, whole message", WHOLE),
    "Hash": (16704, "SHA3-256", HASH),
}
NOTHING = "        with no axioms, no gaps and nothing assumed"


def antt(project: Path, *arguments: str) -> tuple[bool, str]:
    done = subprocess.run([ANTT, *arguments], cwd=project, capture_output=True, text=True)
    return done.returncode == 0, done.stdout + done.stderr


def expect(ok: bool, what: str, detail: str = "") -> None:
    print(("ok      " if ok else "FAILED  ") + what, flush=True)
    if not ok:
        sys.exit(detail)


def check(project: Path, module: str) -> tuple[bool, str]:
    """Whether AnTT accepts all of a module. An empty or unfinished check doesn't count."""
    # Without --no-cache, AnTT takes what an earlier run checked on trust.
    ok, said = antt(project, "check", "--no-cache", *STEPS, f"src/{module}.antt")
    source = (project / f"src/{module}.antt").read_text()
    counts = re.search(rf"{module}\.antt: (\d+) declaration\(s\) admitted, 0 rejected, 0 with holes", said)
    declared = len(re.findall(r"^(?:abbrev )?(?:pub )?[\w'-]+ : ", source, re.M))
    return ok and counts is not None and int(counts[1]) == declared, said


def assumes_nothing(project: Path, module: str) -> tuple[bool, str]:
    """Whether AnTT reports that the module has no axioms and no gaps, and rests on none."""
    _, report = antt(project, "report", *STEPS, f"src/{module}.antt")
    if "{" not in report:
        sys.exit(f"verify: AnTT gave no report on {module}\n{report[:2000]}")
    found = json.loads(report[report.index("{") : report.rindex("}") + 1])
    clean = found["verdict"] == "accepted" and not found["trust"]["assumed"] and not any(found["holes"].values())
    return clean, report[:2000]


def scratch_project(project: Path) -> Path:
    """Makes a project that can use the proof, for certificates that aren't part of it."""
    (project / "src").mkdir()
    settings = json.loads((PROOF / "antt-project.json").read_text())
    mounts = {name: os.path.relpath(PROOF / path, project) for name, path in settings["mounts"].items()}
    settings.update(name="Certificates", mounts=mounts | {"Timing": os.path.relpath(PROOF, project)})
    (project / "antt-project.json").write_text(json.dumps(settings, indent=2))
    (project / "src/Lib.antt").write_text("pub mod Certificate\n")
    return project


def check_others(program: Path, certificates: list[Path], project: Path) -> None:
    """Certificates that aren't part of the proof here, about any program."""
    for path in (program, *certificates):
        if not path.is_file():
            sys.exit(f"verify: there is no file {path}")
    for path in certificates:
        # AnTT gets the text that was audited, whatever happens to the file meanwhile.
        copy = project / "src/Certificate.antt"
        copy.write_text(path.read_text())
        audit = subprocess.run([sys.executable, ROOT / "scripts/audit.py", program, copy], capture_output=True, text=True)
        expect(audit.returncode == 0, f"{path.name}: can be read in full, and has the bytes of the program", audit.stderr)
        accepted, said = check(project, "Certificate")
        expect(accepted, "        proved", said[:2000])
        clean, report = assumes_nothing(project, "Certificate")
        expect(clean, NOTHING, report)
        print(f"\n{audit.stdout}", flush=True)
    print("The theorem is about what is said above. Whether that is enough, such as whether all that is taken to be the same")
    print("really is public, is for you to judge.")


def main() -> None:
    if not ANTT.exists():
        sys.exit("verify: AnTT isn't built yet. Run scripts/setup.sh first.")
    if len(sys.argv) == 2:
        sys.exit("usage: scripts/verify.py [PROGRAM CERTIFICATE...]")
    with tempfile.TemporaryDirectory(dir=ROOT / "deps", prefix="certificates-") as folder:
        project = scratch_project(Path(folder))
        if len(sys.argv) > 2:
            check_others(Path(sys.argv[1]), [Path(name) for name in sys.argv[2:]], project)
        else:
            check_ours(project)


def check_ours(project: Path) -> None:
    """The proofs of the README, and false claims."""
    start = time.time()

    audit = subprocess.run([sys.executable, ROOT / "scripts/audit.py"], capture_output=True, text=True)
    expect(audit.returncode == 0, "the certificates have the bytes of the compiled programs", audit.stderr)

    for module, (theorem, what) in MODULES.items():
        source = (PROOF / f"src/{module}.antt").read_text()
        accepted, said = check(PROOF, module)
        expect(accepted and f"\npub {theorem} : " in source, f"proved: {what}", said)
        clean, report = assumes_nothing(PROOF, module)
        expect(clean, NOTHING, report)

    for module, (first, name, false_claims) in CERTIFICATES.items():
        certificate = (PROOF / f"src/{module}.antt").read_text()
        (project / "src/Certificate.antt").write_text(certificate)
        accepted, said = check(project, "Certificate")
        expect(accepted, f"{name}: a copy of the certificate is accepted", said[:2000])
        for what, pattern, change, refused in false_claims:
            text, count = re.subn(pattern.replace("START", str(first)), change, certificate, count=1, flags=re.M)
            if count != 1 or text == certificate:
                sys.exit(f"verify: couldn't make the false claim that {what}")
            (project / "src/Certificate.antt").write_text(text)
            accepted, said = check(project, "Certificate")
            right = not accepted and re.search(rf"TypeMismatch: in `{refused}`", said) is not None
            expect(right, f"{name}: refused if {what}", said[:2000])

    print(f"All as claimed, in {time.time() - start:.0f} seconds.")


if __name__ == "__main__":
    main()
