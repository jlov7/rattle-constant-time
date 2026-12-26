#!/usr/bin/env python3
"""Runs the checks that the README shows. Run scripts/setup.sh first.

1. The bytes in the certificates are those of the compiled programs.
2. AnTT accepts the proofs, and they assume nothing.
3. AnTT refuses each certificate when one thing in it is made false, in several ways, so an acceptance means something.

usage: scripts/verify.py
       scripts/verify.py --half 1|2                 every other one of these checks, to share them between two machines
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
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from itertools import islice
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROOF = ROOT / "proof"
ANTT = Path(os.environ.get("ANTT", ROOT / "deps/rattle/antt/target/release/antt"))
STEPS = ("--step-limit", "1000000000")
# How many checks run side by side. The largest take up to 12 GB of memory each.
MEMORY = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
AT_ONCE = max(1, min((os.cpu_count() or 1) // 4, MEMORY // (14 * 2**30)))
# Whether it went as it should, what to say, and what to show if it didn't.
Result = tuple[bool, str, str]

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
    "Ed448KeyExample": ("every_side", "making an Ed448 public key is constant-time, for each way that the stack can lie"),
    "Ed448SignExample": ("every_side", "signing with Ed448 is constant-time, for each way that the stack can lie"),
    "MlKemExample": ("every_side", "ML-KEM-768 decapsulation is constant-time, for each way that the stack can lie"),
    "MlKemEncapsExample": ("every_side", "ML-KEM-768 encapsulation is constant-time, for each way that the stack can lie"),
    "MlKemSendExample": ("every_side", "the sender's whole ML-KEM-768 operation is constant-time, for each way that the stack can lie"),
    "MlKemReceiveExample": ("every_side", "the receiver's whole ML-KEM-768 operation is constant-time up to one branch, for each way that the stack can lie"),
    "MlKemKeysExample": ("only_the_seed", "nothing shows of the secret that an ML-KEM-768 key pair is made from, but for the public seed"),
    "MlKem1024SendExample": ("every_side", "the sender's whole ML-KEM-1024 operation is constant-time, for each way that the stack can lie"),
    "MlKem1024ReceiveExample": ("every_side", "the receiver's whole ML-KEM-1024 operation is constant-time up to one branch, for each way that the stack can lie"),
    "MlKem1024KeysExample": ("only_the_seed", "nothing shows of the secret that an ML-KEM-1024 key pair is made from, but for the public seed"),
    "ServerExample": ("every_side", "the server's half of X25519MLKEM768 is constant-time up to one branch, for each way that the stack can lie"),
    "ClientExample": ("every_side", "the client's last step of X25519MLKEM768 is constant-time up to two branches, for each way that the stack can lie"),
    "ClientKeysExample": ("only_the_seed", "nothing shows of the secrets that the client's key pair is made from, but for the public seed"),
}
# What is false, where, the change, and the declaration that AnTT then has to refuse.
FalseClaim = tuple[str, str, str | Callable[[re.Match[str]], str], str]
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
KEY = [
    FIRST_BYTE,
    ("it writes 56 bytes, not 57", r"(\(fork 0 \[ record \{ register = 6; from = 0; to = )57", r"\g<1>56", "pointed"),
    ("the secret key's address may differ too", r"(?s)(^part = record .*?parameters = \[ (?:\w+, ){7})public", r"\1secret", "accepted"),
]
SIGN = [
    FIRST_BYTE,
    ("the signature has 113 bytes, not 114", r"(^signature = .*?to = )114", r"\g<1>113", "across"),
    ("the hash's state is 8 bytes further up", r"(^place_of_state = record \{ at = )(\d+)", lambda m: f"{m[1]}{int(m[2]) + 8}", "across"),
    ("the message's length may differ too", r"(?s)(^part = record .*?parameters = \[ (?:\w+, ){2})public", r"\1secret", "accepted"),
]
STEADY = (
    "`andps`, `andnps` and `orps` don't count as steady",
    r"^from Timing\.Bitwise use bitwise, bitwise-is-careful$",
    "from Timing.Steady use listed as bitwise\nfrom Timing.Together use listed-is-careful as bitwise-is-careful",
    "accepted",
)
KEM = [
    FIRST_BYTE,
    ("the key is for another size of ML-KEM", r"(^given = .*?place = 1; is = )3", r"\g<1>4", "accepted"),
    ("nothing is said of whether the key has a private part", r"(^given = .*), record \{ through = 7; place = 13959; is = 1 \}", r"\1", "accepted"),
    ("it writes 31 bytes, not 32", r"(^reach = .*?to = )32", r"\g<1>31", "numbered"),
    STEADY,
    ("it lists an instruction that the proof doesn't go over", r"(?s)(^lines = .*?)leaf", r"\1(fork 1 (line (Inst.Ret) 2) leaf leaf)", "followed"),
    ("the ciphertext's address may differ too", r"(?s)(^part = record .*?parameters = \[ (?:\w+(?: \d+)?, ){6})public", r"\1secret", "accepted"),
]
ENCAPS = [
    FIRST_BYTE,
    KEM[1],
    ("it writes 1,087 bytes of ciphertext, not 1,088", r"(^reach = .*?to = )1088", r"\g<1>1087", "numbered"),
    STEADY,
    ("the random bytes' address may differ too", r"(?s)(^part = record .*?parameters = \[ (?:\w+(?: \d+)?, ){6})public", r"\1secret", "accepted"),
]
SEND = [
    FIRST_BYTE,
    ("the last byte of the key that was sent may be secret", r"(^told = .*?to = )1184", r"\g<1>1183", "accepted"),
    ("it writes 1,087 bytes of ciphertext, not 1,088", r"(^reach = .*?to = )1088", r"\g<1>1087", "carried"),
    ("there is room for 1,089 bytes of ciphertext", r"(^begins = \[ byte \d+ )64", r"\g<1>65", "carried"),
    ("the last of Keccak's constants may be secret", r"(^table = .*?length = )192", r"\g<1>184", "accepted"),
    ("an index is below 255, not 256", r"(?s)(\A.*)less_than 256", r"\1less_than 255", "carried"),
    STEADY,
    ("the random bytes' address may differ too", r"(?s)(^part = record .*?parameters = \[ (?:\w+(?: \d+)?, ){1})public", r"\1secret", "accepted"),
]
RECEIVE = [
    FIRST_BYTE,
    ("two calls look the same though a number in one key is too large", r"^  places = partings;$", "  places = [];", "carried"),
    ("nothing marks the branch where two calls may part", r"\(may_part_at partings grown\.nodes\)", "grown.nodes", "accepted"),
    ("the last byte of the public key's hash may be secret", r"(^told = .*?to = )2368", r"\g<1>2367", "accepted"),
    ("it writes 31 bytes of shared secret, not 32", r"(^reach = .*?to = )32", r"\g<1>31", "carried"),
    STEADY,
    ("the ciphertext's address may differ too", r"(?s)(^part = record .*?parameters = \[ (?:\w+(?: \d+)?, ){1})public", r"\1secret", "accepted"),
]
SERVER = [
    FIRST_BYTE,
    ("two calls look the same whatever X25519 gives", r"^  places = partings;$", "  places = [];", "carried"),
    ("nothing marks the branch where two calls may part", r"\(may_part_at partings grown\.nodes\)", "grown.nodes", "accepted"),
    ("two calls may part at the next branch", r"^  places = partings;$", "  places = [ 77815 ];", "carried"),
    ("the last byte that the client sent may be secret", r"(^told = .*?to = )1216", r"\g<1>1215", "accepted"),
    ("it writes 63 bytes of shared secret, not 64", r"(^reach = .*?register = 8; from = 0; to = )64", r"\g<1>63", "carried"),
    ("an index is below 991, not 992", r"(^s\d+ = \[ anything, \(less_than )992", r"\g<1>991", "carried"),
    STEADY,
    ("the X25519 secret's address may differ too", r"(?s)(^part = record .*?parameters = \[ (?:\w+(?: \d+)?, ){2})public", r"\1secret", "accepted"),
]
CLIENT = [
    FIRST_BYTE,
    ("two calls look the same though a number in one key is too large", r"^  places = partings;$", "  places = [ 79526 ];", "carried"),
    ("two calls look the same whatever X25519 gives", r"^  places = partings;$", "  places = [ 43308 ];", "carried"),
    ("nothing marks the two branches where two calls may part", r"\(may_part_at partings grown\.nodes\)", "grown.nodes", "accepted"),
    ("the last byte of the public key's hash may be secret", r"(^told = .*?to = )2368", r"\g<1>2367", "accepted"),
    ("it writes 63 bytes of shared secret, not 64", r"(^reach = .*?to = )64", r"\g<1>63", "carried"),
    ("nothing is said of single bytes that are the same", r"(?s)^singles = .*?\n\n", "singles = []\n\n", "carried"),
    ("a load of such bytes isn't marked", r"^loads = .*$", "loads = []", "accepted"),
    STEADY,
    ("the private key's address may differ too", r"(?s)(^part = record .*?parameters = \[ (?:\w+(?: \d+)?, ){7})public", r"\1secret", "accepted"),
]
CLIENT_KEYS = [
    FIRST_BYTE,
    ("two calls look the same whatever the public seed is", r"^extra = parting_at the_place$", "extra = parting_at []", "carried"),
    ("nothing marks the load where two calls may part", r"^run = may_part_at the_place grown\.nodes$", "run = grown.nodes", "accepted"),
    ("two calls may part one instruction later", r"^parting = 26489$", "parting = 26498", "accepted"),
    ("one more number is said to be public at that load", r"(?s)(^at_parting = known\n    \[ number 64, number 64, number 0, )secret", r"\1public", "known_there"),
    ("a run may come to that load again, from a node that isn't looked at", r"^later = \[ \((\d+), ", lambda m: f"later = [ ({int(m[1]) + 1}, ", "once"),
    ("it writes 2,431 bytes of private key, not 2,432", r"(^reach = .*?register = 1; from = 0; to = )2432", r"\g<1>2431", "carried"),
    ("it writes 1,215 bytes to send, not 1,216", r"(^reach = .*?register = 2; from = 0; to = )1216", r"\g<1>1215", "carried"),
    STEADY,
    ("the X25519 secret's address may differ too", r"(?s)(^part = record .*?parameters = \[ (?:\w+(?: \d+)?, ){6})public", r"\1secret", "accepted"),
]
MAKE_KEYS = [
    FIRST_BYTE,
    *CLIENT_KEYS[1:4],
    ("one more number is said to be public at that load", r"(?s)(^at_parting = known\n    \[ number 64, )secret", r"\1public", "known_there"),
    CLIENT_KEYS[5],
    ("it writes 2,399 bytes of private key, not 2,400", r"(^reach = .*?register = 8; from = 0; to = )2400", r"\g<1>2399", "carried"),
    ("it writes 1,183 bytes of public key, not 1,184", r"(^reach = .*?register = 2; from = 0; to = )1184", r"\g<1>1183", "carried"),
    STEADY,
    ("the random bytes' address may differ too", r"(?s)(^part = record .*?parameters = \[ (?:\w+(?: \d+)?, ){6})public", r"\1secret", "accepted"),
]
# The same for ML-KEM-1024, for what hangs on its sizes.
SEND_1024 = [
    FIRST_BYTE,
    ("the last byte of the key that was sent may be secret", r"(^told = .*?to = )1568", r"\g<1>1567", "accepted"),
    ("it writes 1,567 bytes of ciphertext, not 1,568", r"(^reach = .*?to = )1568", r"\g<1>1567", "carried"),
    ("there is room for 1,569 bytes of ciphertext", r"(^begins = \[ byte \d+ )32", r"\g<1>33", "carried"),
]
RECEIVE_1024 = [
    *RECEIVE[:3],
    ("the last byte of the public key's hash may be secret", r"(^told = .*?to = )3136", r"\g<1>3135", "accepted"),
    RECEIVE[4],
]
MAKE_KEYS_1024 = [
    *MAKE_KEYS[:3],
    ("it writes 3,167 bytes of private key, not 3,168", r"(^reach = .*?register = 8; from = 0; to = )3168", r"\g<1>3167", "carried"),
    ("it writes 1,567 bytes of public key, not 1,568", r"(^reach = .*?register = 2; from = 0; to = )1568", r"\g<1>1567", "carried"),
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
    "Ed448Key8": (12320, "Ed448 public key", KEY),
    "Ed448Sign8": (12320, "Ed448 signature", SIGN),
    "MlKem8": (17040, "ML-KEM decapsulation", KEM),
    "MlKemEncaps8": (45008, "ML-KEM encapsulation", ENCAPS),
    "MlKemSend8": (44672, "ML-KEM, the sender", SEND),
    "MlKemReceive8": (58208, "ML-KEM, the receiver", RECEIVE),
    "MlKemKeys8": (21760, "ML-KEM key pair", MAKE_KEYS),
    "MlKem1024Send8": (44672, "ML-KEM-1024, the sender", SEND_1024),
    "MlKem1024Receive8": (58208, "ML-KEM-1024, the receiver", RECEIVE_1024),
    "MlKem1024Keys8": (21760, "ML-KEM-1024 key pair", MAKE_KEYS_1024),
    "Server8": (76656, "X25519MLKEM768, the server", SERVER),
    "Client8": (78832, "X25519MLKEM768, the client", CLIENT),
    "ClientKeys8": (75440, "X25519MLKEM768, the client's key pair", CLIENT_KEYS),
}
NOTHING = "        with no axioms, no gaps and nothing assumed"


def antt(project: Path, *arguments: str) -> tuple[bool, str]:
    done = subprocess.run([ANTT, *arguments], cwd=project, capture_output=True, text=True)
    return done.returncode == 0, done.stdout + done.stderr


def threads(module: str) -> tuple[str, str]:
    """How many threads AnTT may use for a module. For the large certificates, each one more takes up to 5 GB more."""
    if not module.startswith(("MlKem", "Server", "Client")):
        return "-j", "4"
    return "-j", "1" if module in ("ClientExample", "ClientKeysExample", "MlKemKeysExample", "MlKemReceiveExample", "MlKem1024KeysExample", "MlKem1024ReceiveExample") or MEMORY < 14 * 2**30 else "2"


def expect(ok: bool, what: str, detail: str = "") -> None:
    print(("ok      " if ok else "FAILED  ") + what, flush=True)
    if not ok:
        sys.exit(detail)


def check(project: Path, module: str, of: str = "") -> tuple[bool, str]:
    """Whether AnTT accepts all of a module, which may be a changed copy `of` another. An empty or unfinished check doesn't count."""
    # Without --no-cache, AnTT takes what an earlier run checked on trust.
    ok, said = antt(project, "check", "--no-cache", *threads(of or module), *STEPS, f"src/{module}.antt")
    source = (project / f"src/{module}.antt").read_text()
    counts = re.search(rf"{module}\.antt: (\d+) declaration\(s\) admitted, 0 rejected, 0 with holes", said)
    declared = len(re.findall(r"^(?:abbrev )?(?:pub )?(?:data )?[\w'-]+ : ", source, re.M))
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
    (project / "src").mkdir(parents=True)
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
        # What it is called says how large it may be.
        accepted, said = check(project, "Certificate", path.stem)
        expect(accepted, "        proved", said[:2000])
        clean, report = assumes_nothing(project, "Certificate")
        expect(clean, NOTHING, report)
        print(f"\n{audit.stdout}", flush=True)
    print("The theorem is about what is said above. Whether that is enough, such as whether all that is taken to be the same")
    print("really is public, is for you to judge.")


def main() -> None:
    if not ANTT.exists():
        sys.exit("verify: AnTT isn't built yet. Run scripts/setup.sh first.")
    half = {("--half", "1"): 0, ("--half", "2"): 1}.get(tuple(sys.argv[1:]))
    if len(sys.argv) == 2 or (sys.argv[1:2] == ["--half"] and half is None):
        sys.exit("usage: scripts/verify.py [--half 1|2 | PROGRAM CERTIFICATE...]")
    with tempfile.TemporaryDirectory(dir=ROOT / "deps", prefix="certificates-") as folder:
        if len(sys.argv) > 2 and half is None:
            check_others(Path(sys.argv[1]), [Path(name) for name in sys.argv[2:]], scratch_project(Path(folder) / "others"))
        else:
            check_ours(Path(folder), half)


def proved(module: str, theorem: str, what: str) -> list[Result]:
    """Checks one of the proofs here."""
    source = (PROOF / f"src/{module}.antt").read_text()
    accepted, said = check(PROOF, module)
    results = [(accepted and f"\npub {theorem} : " in source, f"proved: {what}", said)]
    # A check goes over everything in the files that a proof uses, but a report only over what the proof itself uses.
    used = [f"{module.removesuffix('Example')}{tilt}" for tilt in (8, 24, 40, 56)] if module.startswith(("Ed448", "MlKem", "Server", "Client")) else []
    for part in [module, *used] if accepted else []:
        clean, report = assumes_nothing(PROOF, part)
        results.append((clean, f"        {part}: {NOTHING.strip()}" if used else NOTHING, report))
    return results


def copied(project: Path, module: str, name: str) -> list[Result]:
    """Without this, a refusal could be due to the place that a false claim is checked in."""
    (project / "src/Certificate.antt").write_text((PROOF / f"src/{module}.antt").read_text())
    accepted, said = check(project, "Certificate", module)
    return [(accepted, f"{name}: a copy of the certificate is accepted", said[:2000])]


def refuses(project: Path, module: str, first: int, name: str, claim: FalseClaim, proof: Path = PROOF) -> list[Result]:
    """Makes one thing in a certificate of `proof` false, and checks that AnTT refuses it for that reason."""
    what, pattern, change, refused = claim
    certificate = (proof / f"src/{module}.antt").read_text()
    text, count = re.subn(pattern.replace("START", str(first)), change, certificate, count=1, flags=re.M)
    if count != 1 or text == certificate:
        return [(False, f"{name}: refused if {what}", "verify: couldn't make this false claim")]
    (project / "src/Certificate.antt").write_text(text)
    accepted, said = check(project, "Certificate", module)
    right = not accepted and re.search(rf"TypeMismatch: in `{refused}`", said) is not None
    return [(right, f"{name}: refused if {what}", said[:2000])]


def check_ours(folder: Path, half: int | None) -> None:
    """The proofs of the README, and false claims. All of them, or every other one from the first (0) or the second (1)."""
    start = time.time()

    audit = subprocess.run([sys.executable, ROOT / "scripts/audit.py"], capture_output=True, text=True)
    expect(audit.returncode == 0, "the certificates have the bytes of the compiled programs", audit.stderr)

    def checks() -> Iterator[Callable[[], list[Result]]]:
        for module, (theorem, what) in MODULES.items():
            yield partial(proved, module, theorem, what)
        for module, (first, name, false_claims) in CERTIFICATES.items():
            yield partial(copied, scratch_project(folder / module), module, name)
            for number, claim in enumerate(false_claims):
                yield partial(refuses, scratch_project(folder / f"{module}-{number}"), module, first, name, claim)

    pool = ThreadPoolExecutor(AT_ONCE)
    try:
        for results in pool.map(lambda job: job(), checks() if half is None else islice(checks(), half, None, 2)):
            for result in results:
                expect(*result)
    finally:
        pool.shutdown(cancel_futures=True)

    print(f"{'All' if half is None else 'This half is'} as claimed, in {time.time() - start:.0f} seconds.")


if __name__ == "__main__":
    main()
