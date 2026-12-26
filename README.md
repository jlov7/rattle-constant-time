<div align="center">
  <img src="docs/images/mark.svg" alt="" width="84" height="84">

# Constant time for compiled Rattle

**Machine-checked proofs that compiled cryptographic code goes through the same instructions and memory addresses, whatever the secrets are, under stated conditions.**

They cover eighteen functions of X25519, Ed448, ML-KEM, X25519MLKEM768 and SHA-3, as compiled by [Rattle](https://github.com/anthropics/rattle).

This is a personal project, not affiliated with Anthropic, which makes Rattle, or with any employer. Nobody has audited it, so [don't rely on it](#what-it-doesnt-say) to protect anything.

[In plain words](#in-plain-words) · [The result](#the-result) · [A test with a clock](#a-test-with-a-clock) · [Check it yourself](#check-it-yourself) · [Try your own code](#try-your-own-code) · [What it doesn't say](#what-it-doesnt-say) · [How it works](#how-it-works) · [Results in full](docs/RESULTS.md) · [Proof guide](docs/PROOF.md)

</div>

## In plain words

Imagine a safe that takes slightly longer to say no when the first digit of your guess is right. You could open it with a stopwatch.

Cryptographic code can leak in the same way. If a secret key changes which instructions run, or which memory is touched, someone who can measure that may recover the key, even though every answer is correct. Such leaks have broken real systems. The defence is called **constant-time** code: the secret must have no influence on either.

<picture>
  <source media="(max-width: 640px)" srcset="docs/images/footprint-mobile.svg">
  <img src="docs/images/footprint.svg" alt="Two panels. In code that leaks, one step differs between key A and key B. In constant-time code, the steps are the same for both keys." width="100%">
</picture>

It is hard to be sure of, because the compiler has the last word. Careful source code can become leaky machine code. So this project looks at the compiled bytes, and has a computer check a mathematical proof about them.

[Rattle](https://github.com/anthropics/rattle) is Anthropic's research language for software that is proved correct down to the bytes that run. Its [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md) says what its proofs don't cover, and timing is on that list. I wanted to see how far I could get with that one gap. The proofs here build on Rattle's own proof checker and models, and leave them unmodified, except in [one place](docs/RESULTS.md#ml-kem-without-the-extra-assumption) that says so.

## The result

For each function in this table, AnTT, Rattle's proof checker, accepts a theorem of this form:

> Call the function twice, from the same place and with the same pointers, but with **different secrets**. Someone who sees the address of every instruction, the address and size of every memory access, and the operands (the values worked on) of every instruction whose speed may depend on them, **sees exactly the same both times.**

| | Function | What may differ between the calls | Beyond the usual conditions |
| --- | --- | --- | --- |
| **X25519**, making a public key | `secret_to_public` | the secret key | none |
| **X25519**, key agreement | `ecdh` | the secret key, and the other side's public key | none |
| **Ed448**, making a public key | `public_key` | the secret key | none |
| **Ed448**, signing | `sign` | the secret key, the message and the context, but not their lengths | none |
| **SHA3-256** of a whole message | `sha3_256` | the message, but not its length | none |
| **SHA-3**, a message in pieces | `append`, and four steps inside | the message and the state, but not the length | the caller has to keep [a rule](docs/RESULTS.md#the-steps-of-sha-3-on-their-own) |
| **ML-KEM-768**, making a key pair | `alice_setup` | the random bytes | assumption A, and [a public seed](docs/RESULTS.md#ml-kem-768-making-a-key-pair) may show |
| **ML-KEM-768**, opening the box | `alice_decapsulate` | the secret parts of the key, and the ciphertext | assumption A, and up to [one check](docs/RESULTS.md#ml-kem-768-the-receivers-whole-operation) of the key. With a clock, I saw [a small difference](#a-test-with-a-clock) on one processor model, in the step below |
| the step inside, once the key is read in | `decapsulate` | the secret key and the ciphertext | [assumption A](docs/RESULTS.md#ml-kem-768-decapsulation) |
| **ML-KEM-768**, making the box | `bob_encapsulate`, and `encapsulate_ex` inside | the random bytes | [assumption A](docs/RESULTS.md#ml-kem-768-encapsulation) |
| **ML-KEM-1024**, the same three steps | the same three functions | the same | [the same](docs/RESULTS.md#ml-kem-1024-the-same-three-steps). Not timed |
| **X25519MLKEM768**, the server's half | `server_respond` | all its secrets | assumption A, and up to [one check](docs/RESULTS.md#x25519mlkem768-the-servers-half) |
| **X25519MLKEM768**, the client's last step | `client_finish` | all its secrets, and the server's answer | assumption A, and up to [two checks](docs/RESULTS.md#x25519mlkem768-the-clients-last-step) |
| **X25519MLKEM768**, the client's key pair | `client_share` | all its secrets | assumption A, and [a public seed](docs/RESULTS.md#x25519mlkem768-the-clients-key-pair) may show |

**The usual conditions** are ones that a caller has to meet, such as where the result may be written. Where things are in memory may show, and so may lengths.

**Assumption A** is that two instructions, `andps` and `orps`, take the same time whatever the data. Intel's list of such instructions doesn't have them. With [a small change to Rattle's compiler](docs/RESULTS.md#ml-kem-without-the-extra-assumption), the assumption isn't needed.

X25519, Ed448 and ML-KEM are for agreeing on keys and signing messages. X25519MLKEM768 joins two of them, and is made for secure web connections that should also hold up against quantum computers.

**[The results in full](docs/RESULTS.md)** go through every function, with its conditions and what each exception means. They also cover the three steps of X25519MLKEM768 [inside a finished program](docs/RESULTS.md#x25519mlkem768-inside-a-finished-program).

The code that is checked was written by others, mostly by Mike Kelly, whose libraries don't claim to be constant-time. See the [credits](#credits).

## A test with a clock

The proofs are about what an observer can see, not about time. So I also timed two of the functions on real processors: `ecdh` of X25519 and `decapsulate` of ML-KEM-768, the same bytes that the proofs are about. This is an experiment, not a proof. It can find a difference, but it can't show that there is none.

**For X25519 it found nothing. For ML-KEM-768 it found a small difference on one processor model, AMD's EPYC 9V74.**

The test calls a function 500,000 times. Each call gets one of two inputs, or kinds of input, in random order, and then a standard statistical test (Welch's t, used in the way of [dudect](https://eprint.iacr.org/2016/1123)) asks whether the times tell the two apart. A score of 4.5 or more counts as a difference. I fixed that limit before I measured anything. These are the highest scores on 16 of GitHub's machines, all that ran this test in two runs ([one](https://github.com/jlov7/rattle-constant-time/actions/runs/51782081210), [two](https://github.com/jlov7/rattle-constant-time/actions/runs/51782286731)):

| Processor | Machines | X25519 | ML-KEM-768 |
| --- | --- | --- | --- |
| AMD EPYC 9V74 | 2 | 3.1 | **23.2** |
| AMD EPYC 7763 | 5 | 3.3 | 3.0 |
| AMD EPYC 9V45 | 4 | 4.4 | 3.1 |
| Intel Xeon, three models | 5 | 2.9 | 2.8 |

On the EPYC 9V74, the time of ML-KEM-768 depended slightly on the key and the box: about 2 to 10 ticks of the processor's clock on average, in a call of about 65,000. It showed for some pairs of keys and not for others. In [earlier runs](https://github.com/jlov7/rattle-constant-time/actions/runs/51780218729) with a test made for the purpose, it started where the message that comes out of the box first goes into the hash. The arithmetic with the secret key comes before that, and showed nothing. The message is secret too, though: the shared key is worked out from it.

**I don't know the cause, or whether anyone could use it.** The proof doesn't rule it out, because it isn't about time. Nor do I know that it has to do with this library in particular: the same step, on the same processor, may do this in other code.

A genuine box and a tampered one couldn't be told apart on any of the 16. But the two EPYC 9V74 only ran an older, rougher form of that comparison, and two still earlier runs on that model had flagged it, with scores of 5.3 and 4.9. So I can't rule it out there.

A test that finds nothing may just be a poor test, so this one is tested too. When both kinds had the same inputs, it saw no difference, as it should. When I added a delay to one kind of call, it found about 200 and about 50 cycles every time, and about 20 cycles in 29 of 32 tries. The three misses were on two noisy machines.

- An earlier version of this test ran on six machines, none of them an EPYC 9V74, and saw no difference. The next run had one, and did.
- Between the two runs I changed how the tampered boxes are made, and nothing else that is measured. Both EPYC 9V74 were in the first run.
- The machines are shared and virtual, so they are noisy. The test compares average times, so it could miss a secret that only makes the times more or less spread out. It tries few keys. I don't know how the processor setting [below](#what-it-doesnt-say) was set.

To try it on your own Linux computer with an Intel or AMD processor:

```sh
cc -O2 -o measure timing/measure.c -lm
./measure x25519 x25519/library.elf 500000
./measure mlkem mlkem/library.elf 500000
```

## Check it yourself

You need Python 3.10 or later, and:

- on Ubuntu 24.04, `sudo apt install git build-essential gawk rustup`
- on macOS, [rustup](https://rustup.rs) and `brew install bash coreutils findutils gnu-sed grep gawk`

Setup downloads Rattle's repository and compiles its proof checker, inside this folder, apart from what the Rust tools keep for themselves. That needs about 8 GB of memory and 2 GB of disk. Verifying takes up to 12 GB for one of the largest checks, or 8 GB where there is less, and runs more of them side by side if there is room. Setup took 3 minutes here on 16 cores with 48 GB. Verifying took about three hours, with one large check at a time, and takes less where several fit side by side. With 4 cores, allow six hours for it. With one check at a time, `steady.py` took about an hour and a quarter and `finished.py` about 20 minutes.

```sh
scripts/setup.sh     # fetches Rattle at a fixed commit and builds its proof checker
scripts/verify.py    # runs the checks shown below
scripts/steady.py    # checks the results for the changed compiler
scripts/finished.py  # checks the three steps inside a finished program
```

<details>
<summary>What it prints when all is well</summary>

```
ok      the certificates have the bytes of the compiled programs
ok      proved: X25519 key agreement is constant-time
ok              with no axioms, no gaps and nothing assumed
ok      proved: making a public key is constant-time
ok              with no axioms, no gaps and nothing assumed
ok      proved: a small example, and why the condition on the result is needed
ok              with no axioms, no gaps and nothing assumed
ok      proved: a step of writing out SHA-3's result is constant-time
ok              with no axioms, no gaps and nothing assumed
ok      proved: runs of it, and why its result can't go over public data
ok              with no axioms, no gaps and nothing assumed
ok      proved: a step of taking a message into SHA-3 is constant-time
ok              with no axioms, no gaps and nothing assumed
ok      proved: runs of it, and why it has to know how full the state can be
ok              with no axioms, no gaps and nothing assumed
ok      proved: taking in a single byte is constant-time
ok              with no axioms, no gaps and nothing assumed
ok      proved: a run of that
ok              with no axioms, no gaps and nothing assumed
ok      proved: taking in any number of bytes that there is room for is constant-time
ok              with no axioms, no gaps and nothing assumed
ok      proved: runs of that, and why there has to be room
ok              with no axioms, no gaps and nothing assumed
ok      proved: taking a whole message into SHA-3 is constant-time
ok              with no axioms, no gaps and nothing assumed
ok      proved: after a call that takes a message in, another can follow
ok              with no axioms, no gaps and nothing assumed
ok      proved: runs of taking in a whole message, and why each part of its condition is needed
ok              with no axioms, no gaps and nothing assumed
ok      proved: SHA3-256 of a whole message is constant-time
ok              with no axioms, no gaps and nothing assumed
ok      proved: any two messages of one length meet its conditions, and runs of it that return
ok              with no axioms, no gaps and nothing assumed
ok      proved: making an Ed448 public key is constant-time, for each way that the stack can lie
ok              Ed448KeyExample: with no axioms, no gaps and nothing assumed
ok              Ed448Key8: with no axioms, no gaps and nothing assumed
ok              Ed448Key24: with no axioms, no gaps and nothing assumed
ok              Ed448Key40: with no axioms, no gaps and nothing assumed
ok              Ed448Key56: with no axioms, no gaps and nothing assumed
ok      proved: signing with Ed448 is constant-time, for each way that the stack can lie
ok              Ed448SignExample: with no axioms, no gaps and nothing assumed
ok              Ed448Sign8: with no axioms, no gaps and nothing assumed
ok              Ed448Sign24: with no axioms, no gaps and nothing assumed
ok              Ed448Sign40: with no axioms, no gaps and nothing assumed
ok              Ed448Sign56: with no axioms, no gaps and nothing assumed
ok      proved: ML-KEM-768 decapsulation is constant-time, for each way that the stack can lie
ok              MlKemExample: with no axioms, no gaps and nothing assumed
ok              MlKem8: with no axioms, no gaps and nothing assumed
ok              MlKem24: with no axioms, no gaps and nothing assumed
ok              MlKem40: with no axioms, no gaps and nothing assumed
ok              MlKem56: with no axioms, no gaps and nothing assumed
ok      proved: ML-KEM-768 encapsulation is constant-time, for each way that the stack can lie
ok              MlKemEncapsExample: with no axioms, no gaps and nothing assumed
ok              MlKemEncaps8: with no axioms, no gaps and nothing assumed
ok              MlKemEncaps24: with no axioms, no gaps and nothing assumed
ok              MlKemEncaps40: with no axioms, no gaps and nothing assumed
ok              MlKemEncaps56: with no axioms, no gaps and nothing assumed
ok      proved: the sender's whole ML-KEM-768 operation is constant-time, for each way that the stack can lie
ok              MlKemSendExample: with no axioms, no gaps and nothing assumed
ok              MlKemSend8: with no axioms, no gaps and nothing assumed
ok              MlKemSend24: with no axioms, no gaps and nothing assumed
ok              MlKemSend40: with no axioms, no gaps and nothing assumed
ok              MlKemSend56: with no axioms, no gaps and nothing assumed
ok      proved: the receiver's whole ML-KEM-768 operation is constant-time up to one branch, for each way that the stack can lie
ok              MlKemReceiveExample: with no axioms, no gaps and nothing assumed
ok              MlKemReceive8: with no axioms, no gaps and nothing assumed
ok              MlKemReceive24: with no axioms, no gaps and nothing assumed
ok              MlKemReceive40: with no axioms, no gaps and nothing assumed
ok              MlKemReceive56: with no axioms, no gaps and nothing assumed
ok      proved: nothing shows of the secret that an ML-KEM-768 key pair is made from, but for the public seed
ok              MlKemKeysExample: with no axioms, no gaps and nothing assumed
ok              MlKemKeys8: with no axioms, no gaps and nothing assumed
ok              MlKemKeys24: with no axioms, no gaps and nothing assumed
ok              MlKemKeys40: with no axioms, no gaps and nothing assumed
ok              MlKemKeys56: with no axioms, no gaps and nothing assumed
ok      proved: the sender's whole ML-KEM-1024 operation is constant-time, for each way that the stack can lie
ok              MlKem1024SendExample: with no axioms, no gaps and nothing assumed
ok              MlKem1024Send8: with no axioms, no gaps and nothing assumed
ok              MlKem1024Send24: with no axioms, no gaps and nothing assumed
ok              MlKem1024Send40: with no axioms, no gaps and nothing assumed
ok              MlKem1024Send56: with no axioms, no gaps and nothing assumed
ok      proved: the receiver's whole ML-KEM-1024 operation is constant-time up to one branch, for each way that the stack can lie
ok              MlKem1024ReceiveExample: with no axioms, no gaps and nothing assumed
ok              MlKem1024Receive8: with no axioms, no gaps and nothing assumed
ok              MlKem1024Receive24: with no axioms, no gaps and nothing assumed
ok              MlKem1024Receive40: with no axioms, no gaps and nothing assumed
ok              MlKem1024Receive56: with no axioms, no gaps and nothing assumed
ok      proved: nothing shows of the secret that an ML-KEM-1024 key pair is made from, but for the public seed
ok              MlKem1024KeysExample: with no axioms, no gaps and nothing assumed
ok              MlKem1024Keys8: with no axioms, no gaps and nothing assumed
ok              MlKem1024Keys24: with no axioms, no gaps and nothing assumed
ok              MlKem1024Keys40: with no axioms, no gaps and nothing assumed
ok              MlKem1024Keys56: with no axioms, no gaps and nothing assumed
ok      proved: the server's half of X25519MLKEM768 is constant-time up to one branch, for each way that the stack can lie
ok              ServerExample: with no axioms, no gaps and nothing assumed
ok              Server8: with no axioms, no gaps and nothing assumed
ok              Server24: with no axioms, no gaps and nothing assumed
ok              Server40: with no axioms, no gaps and nothing assumed
ok              Server56: with no axioms, no gaps and nothing assumed
ok      proved: the client's last step of X25519MLKEM768 is constant-time up to two branches, for each way that the stack can lie
ok              ClientExample: with no axioms, no gaps and nothing assumed
ok              Client8: with no axioms, no gaps and nothing assumed
ok              Client24: with no axioms, no gaps and nothing assumed
ok              Client40: with no axioms, no gaps and nothing assumed
ok              Client56: with no axioms, no gaps and nothing assumed
ok      proved: nothing shows of the secrets that the client's key pair is made from, but for the public seed
ok              ClientKeysExample: with no axioms, no gaps and nothing assumed
ok              ClientKeys8: with no axioms, no gaps and nothing assumed
ok              ClientKeys24: with no axioms, no gaps and nothing assumed
ok              ClientKeys40: with no axioms, no gaps and nothing assumed
ok              ClientKeys56: with no axioms, no gaps and nothing assumed
ok      key agreement: a copy of the certificate is accepted
ok      key agreement: refused if the code has another first byte
ok      key agreement: refused if it writes 31 bytes, not 32
ok      key agreement: refused if the secret key's address may differ too
ok      public key: a copy of the certificate is accepted
ok      public key: refused if the code has another first byte
ok      public key: refused if it writes 31 bytes, not 32
ok      public key: refused if the secret key's address may differ too
ok      SHA-3 output: a copy of the certificate is accepted
ok      SHA-3 output: refused if the code has another first byte
ok      SHA-3 output: refused if only half of its place in the state is public
ok      SHA-3 output: refused if secrets may go over what is public
ok      SHA-3 output: refused if the length may differ too
ok      SHA-3 input: a copy of the certificate is accepted
ok      SHA-3 input: refused if the code has another first byte
ok      SHA-3 input: refused if the state may hold 208 bytes, not 200
ok      SHA-3 input: refused if nothing is said of how full the state is
ok      SHA-3 input: refused if how full the state is may be secret
ok      SHA-3 input, one byte: a copy of the certificate is accepted
ok      SHA-3 input, one byte: refused if the code has another first byte
ok      SHA-3 input, one byte: refused if the state may hold 201 bytes, not 200
ok      SHA-3 input, bytes: a copy of the certificate is accepted
ok      SHA-3 input, bytes: refused if the code has another first byte
ok      SHA-3 input, bytes: refused if the state may hold 201 bytes, not 200
ok      SHA-3 input, bytes: refused if nothing is said of how much room there is
ok      SHA-3 input, bytes: refused if the length may differ too
ok      SHA-3 input, whole message: a copy of the certificate is accepted
ok      SHA-3 input, whole message: refused if the code has another first byte
ok      SHA-3 input, whole message: refused if the state may hold 208 bytes, not 200
ok      SHA-3 input, whole message: refused if the block size may be any number up to 200
ok      SHA-3 input, whole message: refused if the length may differ too
ok      SHA3-256: a copy of the certificate is accepted
ok      SHA3-256: refused if the code has another first byte
ok      SHA3-256: refused if it writes 31 bytes, not 32
ok      SHA3-256: refused if it makes a state with blocks of 144 bytes, not 136
ok      SHA3-256: refused if the length may differ too
ok      Ed448 public key: a copy of the certificate is accepted
ok      Ed448 public key: refused if the code has another first byte
ok      Ed448 public key: refused if it writes 56 bytes, not 57
ok      Ed448 public key: refused if the secret key's address may differ too
ok      Ed448 signature: a copy of the certificate is accepted
ok      Ed448 signature: refused if the code has another first byte
ok      Ed448 signature: refused if the signature has 113 bytes, not 114
ok      Ed448 signature: refused if the hash's state is 8 bytes further up
ok      Ed448 signature: refused if the message's length may differ too
ok      ML-KEM decapsulation: a copy of the certificate is accepted
ok      ML-KEM decapsulation: refused if the code has another first byte
ok      ML-KEM decapsulation: refused if the key is for another size of ML-KEM
ok      ML-KEM decapsulation: refused if nothing is said of whether the key has a private part
ok      ML-KEM decapsulation: refused if it writes 31 bytes, not 32
ok      ML-KEM decapsulation: refused if `andps`, `andnps` and `orps` don't count as steady
ok      ML-KEM decapsulation: refused if it lists an instruction that the proof doesn't go over
ok      ML-KEM decapsulation: refused if the ciphertext's address may differ too
ok      ML-KEM encapsulation: a copy of the certificate is accepted
ok      ML-KEM encapsulation: refused if the code has another first byte
ok      ML-KEM encapsulation: refused if the key is for another size of ML-KEM
ok      ML-KEM encapsulation: refused if it writes 1,087 bytes of ciphertext, not 1,088
ok      ML-KEM encapsulation: refused if `andps`, `andnps` and `orps` don't count as steady
ok      ML-KEM encapsulation: refused if the random bytes' address may differ too
ok      ML-KEM, the sender: a copy of the certificate is accepted
ok      ML-KEM, the sender: refused if the code has another first byte
ok      ML-KEM, the sender: refused if the last byte of the key that was sent may be secret
ok      ML-KEM, the sender: refused if it writes 1,087 bytes of ciphertext, not 1,088
ok      ML-KEM, the sender: refused if there is room for 1,089 bytes of ciphertext
ok      ML-KEM, the sender: refused if the last of Keccak's constants may be secret
ok      ML-KEM, the sender: refused if an index is below 255, not 256
ok      ML-KEM, the sender: refused if `andps`, `andnps` and `orps` don't count as steady
ok      ML-KEM, the sender: refused if the random bytes' address may differ too
ok      ML-KEM, the receiver: a copy of the certificate is accepted
ok      ML-KEM, the receiver: refused if the code has another first byte
ok      ML-KEM, the receiver: refused if two calls look the same though a number in one key is too large
ok      ML-KEM, the receiver: refused if nothing marks the branch where two calls may part
ok      ML-KEM, the receiver: refused if the last byte of the public key's hash may be secret
ok      ML-KEM, the receiver: refused if it writes 31 bytes of shared secret, not 32
ok      ML-KEM, the receiver: refused if `andps`, `andnps` and `orps` don't count as steady
ok      ML-KEM, the receiver: refused if the ciphertext's address may differ too
ok      ML-KEM key pair: a copy of the certificate is accepted
ok      ML-KEM key pair: refused if the code has another first byte
ok      ML-KEM key pair: refused if two calls look the same whatever the public seed is
ok      ML-KEM key pair: refused if nothing marks the load where two calls may part
ok      ML-KEM key pair: refused if two calls may part one instruction later
ok      ML-KEM key pair: refused if one more number is said to be public at that load
ok      ML-KEM key pair: refused if a run may come to that load again, from a node that isn't looked at
ok      ML-KEM key pair: refused if it writes 2,399 bytes of private key, not 2,400
ok      ML-KEM key pair: refused if it writes 1,183 bytes of public key, not 1,184
ok      ML-KEM key pair: refused if `andps`, `andnps` and `orps` don't count as steady
ok      ML-KEM key pair: refused if the random bytes' address may differ too
ok      ML-KEM-1024, the sender: a copy of the certificate is accepted
ok      ML-KEM-1024, the sender: refused if the code has another first byte
ok      ML-KEM-1024, the sender: refused if the last byte of the key that was sent may be secret
ok      ML-KEM-1024, the sender: refused if it writes 1,567 bytes of ciphertext, not 1,568
ok      ML-KEM-1024, the sender: refused if there is room for 1,569 bytes of ciphertext
ok      ML-KEM-1024, the receiver: a copy of the certificate is accepted
ok      ML-KEM-1024, the receiver: refused if the code has another first byte
ok      ML-KEM-1024, the receiver: refused if two calls look the same though a number in one key is too large
ok      ML-KEM-1024, the receiver: refused if nothing marks the branch where two calls may part
ok      ML-KEM-1024, the receiver: refused if the last byte of the public key's hash may be secret
ok      ML-KEM-1024, the receiver: refused if it writes 31 bytes of shared secret, not 32
ok      ML-KEM-1024 key pair: a copy of the certificate is accepted
ok      ML-KEM-1024 key pair: refused if the code has another first byte
ok      ML-KEM-1024 key pair: refused if two calls look the same whatever the public seed is
ok      ML-KEM-1024 key pair: refused if nothing marks the load where two calls may part
ok      ML-KEM-1024 key pair: refused if it writes 3,167 bytes of private key, not 3,168
ok      ML-KEM-1024 key pair: refused if it writes 1,567 bytes of public key, not 1,568
ok      X25519MLKEM768, the server: a copy of the certificate is accepted
ok      X25519MLKEM768, the server: refused if the code has another first byte
ok      X25519MLKEM768, the server: refused if two calls look the same whatever X25519 gives
ok      X25519MLKEM768, the server: refused if nothing marks the branch where two calls may part
ok      X25519MLKEM768, the server: refused if two calls may part at the next branch
ok      X25519MLKEM768, the server: refused if the last byte that the client sent may be secret
ok      X25519MLKEM768, the server: refused if it writes 63 bytes of shared secret, not 64
ok      X25519MLKEM768, the server: refused if an index is below 991, not 992
ok      X25519MLKEM768, the server: refused if `andps`, `andnps` and `orps` don't count as steady
ok      X25519MLKEM768, the server: refused if the X25519 secret's address may differ too
ok      X25519MLKEM768, the client: a copy of the certificate is accepted
ok      X25519MLKEM768, the client: refused if the code has another first byte
ok      X25519MLKEM768, the client: refused if two calls look the same though a number in one key is too large
ok      X25519MLKEM768, the client: refused if two calls look the same whatever X25519 gives
ok      X25519MLKEM768, the client: refused if nothing marks the two branches where two calls may part
ok      X25519MLKEM768, the client: refused if the last byte of the public key's hash may be secret
ok      X25519MLKEM768, the client: refused if it writes 63 bytes of shared secret, not 64
ok      X25519MLKEM768, the client: refused if nothing is said of single bytes that are the same
ok      X25519MLKEM768, the client: refused if a load of such bytes isn't marked
ok      X25519MLKEM768, the client: refused if `andps`, `andnps` and `orps` don't count as steady
ok      X25519MLKEM768, the client: refused if the private key's address may differ too
ok      X25519MLKEM768, the client's key pair: a copy of the certificate is accepted
ok      X25519MLKEM768, the client's key pair: refused if the code has another first byte
ok      X25519MLKEM768, the client's key pair: refused if two calls look the same whatever the public seed is
ok      X25519MLKEM768, the client's key pair: refused if nothing marks the load where two calls may part
ok      X25519MLKEM768, the client's key pair: refused if two calls may part one instruction later
ok      X25519MLKEM768, the client's key pair: refused if one more number is said to be public at that load
ok      X25519MLKEM768, the client's key pair: refused if a run may come to that load again, from a node that isn't looked at
ok      X25519MLKEM768, the client's key pair: refused if it writes 2,431 bytes of private key, not 2,432
ok      X25519MLKEM768, the client's key pair: refused if it writes 1,215 bytes to send, not 1,216
ok      X25519MLKEM768, the client's key pair: refused if `andps`, `andnps` and `orps` don't count as steady
ok      X25519MLKEM768, the client's key pair: refused if the X25519 secret's address may differ too
All as claimed, in ... seconds.
```

</details>

"Nothing assumed" means that no step of the proof was skipped. The theorem still has its conditions. The last lines are there to show that the checker can say no: each "refused" is a certificate with one thing made false.

## Try your own code

The tool that found some of the certificates is here too. It needs [Node.js](https://nodejs.org) 20.11 or later. Give it a program that Rattle compiled, and the name of a function:

```sh
node search/find.mjs program my::function my.antt    # looks for a certificate
scripts/verify.py program my.antt                    # checks it, and says what it claims
```

It doesn't know which values are secret. It works out which parameters have to be the same in both calls, and whether those are public is for you to judge. It can't handle all code, and code that uses the heap is mostly out of its reach. If it finds nothing, that doesn't show that a function leaks. The [guide](search/README.md) says how to read the answer, and which of the certificates here it can find.

## What it doesn't say

- **The proof isn't about time.** It is about what the observer above can see. I timed two of the functions as well, as [a test](#a-test-with-a-clock), and on one processor model the time of ML-KEM-768 depended slightly on its input. That is the usual model for constant-time code. It leaves out speculative execution (as in Spectre), power use, and anything else that the model doesn't have.
- **Some instructions are taken to be steady.** Multiplications are among them. The rest are on [Intel's list](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/resources/data-operand-independent-timing-instructions.html) of instructions whose time doesn't depend on their data, or close to ones that are, but for `andps` and `orps` as said above. Intel promises that only while a processor setting (DOITM) is on, and the proof doesn't cover the setting. [More on this](docs/RESULTS.md#which-instructions-are-taken-to-be-steady).
- **It isn't proved that a call finishes without a fault.** What is proved is that if one call hits a fault (for X25519MLKEM768, before the two part), or a step whose result Rattle's description of the processor doesn't define, so does the other, at the same step. The claim ends there.
- **Only these eighteen functions are covered.** Not covered are, among others, checking an Ed448 signature, ML-KEM-512, and reading the result out of SHA-3 when a message went in by pieces. [The full list](docs/RESULTS.md#which-functions-are-covered).
- **It stops where the function returns**, or where Rattle's own check finds that the stack is used up. `ecdh` also says whether the result is all zeros. What a caller does with that isn't covered.
- **It is about these bytes.** They come from my own builds of the libraries, with the proofs of their correctness switched off, and with small extra functions added so that the compiler doesn't drop any as unused. Another build, or the same code inlined into a bigger program, needs its own certificate. I did that for [one finished program](docs/RESULTS.md#x25519mlkem768-inside-a-finished-program), and only for X25519MLKEM768.
- **Nobody has audited this**, and Rattle itself is an unaudited research preview. Don't rely on it to protect anything.

## How it works

<picture>
  <source media="(max-width: 640px)" srcset="docs/images/how-it-works-mobile.svg">
  <img src="docs/images/how-it-works.svg" alt="The X25519 source is compiled. A certificate says, for each instruction, what must be the same whatever the key is. A script compares the bytes in the certificate with the compiled code, and the proof checker AnTT goes over every step. Together they give the claim." width="100%">
</picture>

The picture shows X25519. The others go the same way.

A **certificate** lists, for every instruction, what two calls with different secrets must have in common at that point. For ML-KEM and X25519MLKEM768 it lists only starting points, and AnTT works out the rest before it checks all of it. A small set of **checks** goes over that list. They are proved sound once, for all code: if they pass, the theorem holds under its conditions. So nobody has to trust the analysis in the certificate, or whatever wrote it. The parts of it that belong to the claim, such as what is public, are checked by [`scripts/audit.py`](scripts/audit.py). What the observer sees, and which instructions count as steady, are definitions for you to read: [`Watched.antt`](proof/src/Watched.antt) and [`Steady.antt`](proof/src/Steady.antt), and for those two also [`Bitwise.antt`](proof/src/Bitwise.antt).

| | |
| --- | --- |
| [`proof/src/`](proof/src) | the certificates, the checker, its proof, and the step to Rattle's processor model |
| [`x25519/library.elf`](x25519/library.elf), [`ed448/library.elf`](ed448/library.elf), [`mlkem/library.elf`](mlkem/library.elf), [`sha3/library.elf`](sha3/library.elf) | the compiled libraries |
| [`finished/`](finished) | a finished program, and the certificates for the server's step in it |
| [`steady/`](steady) | the patch for Rattle's compiler, and the library that the changed compiler makes |
| [`timing/`](timing) | the test with a clock |
| [`scripts/`](scripts) | setup, verification, and the comparison of the certificates with the libraries, with a test of that |
| [`search/`](search) | the tool that looks for certificates, with a [guide](search/README.md) |
| [`docs/RESULTS.md`](docs/RESULTS.md) | what is proved about each function, with its conditions |
| [`docs/PROOF.md`](docs/PROOF.md) | the theorem as AnTT reads it, a map of the proof, and what has to be trusted |

<details>
<summary>Which certificate is where in <code>proof/src</code></summary>

| | |
| --- | --- |
| [`proof/src/X25519.antt`](proof/src/X25519.antt) | the certificate for key agreement, and at the end the theorem about it (generated, 22,000 lines) |
| [`proof/src/PublicKey.antt`](proof/src/PublicKey.antt) | the same for making a public key |
| `Ed448Key8`, `24`, `40`, `56`, and `Ed448Sign8`, `24`, `40`, `56` | the same for Ed448, one for each way that the stack can lie (up to 101,000 lines each) |
| [`Ed448KeyExample.antt`](proof/src/Ed448KeyExample.antt), [`Ed448SignExample.antt`](proof/src/Ed448SignExample.antt) | that one of the four fits wherever a caller that keeps to the rules has its stack, and calls that meet the conditions |
| `MlKem8`, `24`, `40`, `56`, and [`MlKemExample.antt`](proof/src/MlKemExample.antt) | the same for ML-KEM-768 decapsulation, and one call followed from beginning to end |
| `MlKemEncaps8`, `24`, `40`, `56`, and [`MlKemEncapsExample.antt`](proof/src/MlKemEncapsExample.antt) | the same for the step that makes the box |
| `MlKemSend8`, `24`, `40`, `56`, and [`MlKemSendExample.antt`](proof/src/MlKemSendExample.antt) | the same for the sender's whole operation |
| `MlKemReceive8`, `24`, `40`, `56`, and [`MlKemReceiveExample.antt`](proof/src/MlKemReceiveExample.antt) | the same for the receiver's whole operation, up to one check, and calls that part there |
| `MlKemKeys8`, `24`, `40`, `56`, and [`MlKemKeysExample.antt`](proof/src/MlKemKeysExample.antt) | the same for making a key pair, that nothing but the public seed shows, and a call that is followed to its end |
| `MlKem1024Send8`, `MlKem1024Receive8`, `MlKem1024Keys8` and so on, and `MlKem1024SendExample`, `MlKem1024ReceiveExample`, `MlKem1024KeysExample` | the same three for ML-KEM-1024, but no key pair is followed to its end |
| `Server8`, `24`, `40`, `56`, and [`ServerExample.antt`](proof/src/ServerExample.antt) | the same for the server's half of X25519MLKEM768, up to one check |
| `Client8`, `24`, `40`, `56`, and [`ClientExample.antt`](proof/src/ClientExample.antt) | the same for the client's last step, up to two checks, and calls that part at each |
| `ClientKeys8`, `24`, `40`, `56`, and [`ClientKeysExample.antt`](proof/src/ClientKeysExample.antt) | the same for the client's key pair, that nothing but the public seed shows, and a call that is followed to its end |
| [`Hash.antt`](proof/src/Hash.antt) | the same for SHA3-256 of a whole message (23,800 lines) |
| [`Append.antt`](proof/src/Append.antt), [`AppendLanes.antt`](proof/src/AppendLanes.antt), [`AppendByte.antt`](proof/src/AppendByte.antt), [`AppendBytes.antt`](proof/src/AppendBytes.antt), [`ExtractLanes.antt`](proof/src/ExtractLanes.antt) | the same for the steps of SHA-3 |
| [`AppendReturned.antt`](proof/src/AppendReturned.antt) | what holds when a call of `append` has returned, so that another can follow |

</details>

## About this project

I'm Jason Lovell, and I made this in my own time to learn how far proofs about compiled code can go. AI agents wrote most of the proofs, the scripts and the text, under my direction. That is one more reason to run the check instead of taking my word for it.

The proof checker can tell whether the proof holds. It can't tell whether I chose the right thing to prove, or described it well. If you find a mistake in either, please [open an issue](https://github.com/jlov7/rattle-constant-time/issues). I'd like to know.

## Credits

This builds on [Rattle and AnTT](https://github.com/anthropics/rattle) by Anthropic, [rattle-x25519](https://github.com/mikekelly/rattle-x25519), [rattle-ed448](https://github.com/mikekelly/rattle-ed448), [rattle-mlkem](https://github.com/mikekelly/rattle-mlkem), [rattle-x25519mlkem768](https://github.com/mikekelly/rattle-x25519mlkem768) and [rattle-sha3](https://github.com/mikekelly/rattle-sha3) by Mike Kelly, and [HACL*](https://github.com/hacl-star/hacl-star), [fiat-crypto](https://github.com/mit-plv/fiat-crypto) and [SymCrypt](https://github.com/microsoft/SymCrypt), from which those libraries, or parts of them, were ported. Proofs of constant time have been done for other languages and compilers for years, and [`docs/PROOF.md`](docs/PROOF.md#related-work) names the closest.

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

---

<sub>This is a personal research and development project. It is not affiliated with, endorsed by, or sponsored by my employer. Any views expressed are my own. It is also independent of Anthropic and of the authors of the projects it builds on.</sub>
