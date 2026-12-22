<div align="center">
  <img src="docs/images/mark.svg" alt="" width="84" height="84">

# Constant time for compiled Rattle

**A machine-checked proof that compiled X25519, making a public key and agreeing on a shared one, goes through the same instructions and memory addresses whatever the secret key is.**

[In plain words](#in-plain-words) · [The result](#the-result) · [Check it yourself](#check-it-yourself) · [Try your own code](#try-your-own-code) · [What it doesn't say](#what-it-doesnt-say) · [How it works](#how-it-works) · [Proof guide](docs/PROOF.md)

</div>

## In plain words

Imagine a safe that takes slightly longer to say no when the first digit of your guess is right. You could open it with a stopwatch.

Cryptographic code can leak in the same way. If a secret key changes which instructions run, or which memory is touched, someone who can measure that may recover the key, even though every answer is correct. Such leaks have broken real systems. The defence is called **constant-time** code: the secret must have no influence on either.

<picture>
  <source media="(max-width: 640px)" srcset="docs/images/footprint-mobile.svg">
  <img src="docs/images/footprint.svg" alt="Two panels. In code that leaks, one step differs between key A and key B. In constant-time code, the steps are the same for both keys." width="100%">
</picture>

It is hard to be sure of, because the compiler has the last word. Careful source code can become leaky machine code. So this project looks at the compiled bytes, and has a computer check a mathematical proof about them.

[Rattle](https://github.com/anthropics/rattle) is Anthropic's research language for software that is proved correct down to the bytes that run. Its [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md) says what its proofs don't cover, and timing is on that list. I wanted to see how far I could get with that one gap. The proof here builds on Rattle's own proof checker and models, and leaves them unmodified.

## The result

X25519 is a way for two computers to agree on a shared key, and it is widely used in secure web connections. Each side does two things with its secret key: it makes a public key to send, and it combines the secret key with the other side's public key.

The code for both is from Mike Kelly's [rattle-x25519](https://github.com/mikekelly/rattle-x25519), whose own proofs say that it computes the right answers. Its README says of constant time: "Not claimed". The functions are `secret_to_public` and `ecdh`. With all that they call, Rattle's compiler made 16 functions of them, 28,295 bytes.

For each of the two, AnTT, Rattle's proof checker, accepts this theorem:

> Call the function twice, from the same place and with the same pointers (where the keys and the result are in memory), but with **different secret keys**. For `ecdh`, the other side's public key may differ too. An observer who sees the address of every instruction, the address and size of every memory access, and the operands (the values worked on) of every instruction whose speed may depend on them, **sees exactly the same both times.**

Two conditions matter to a caller. The 32 bytes of the result must not land on the function's own working memory (its part of the stack), and the program must be loaded where ordinary programs are (below address 2^47). The rest are in [docs/PROOF.md](docs/PROOF.md#what-it-assumes).

Rattle has a simple description of the processor, which its own compiler proof uses, and a detailed one. The full theorem is about the simple one. For the detailed one, what is proved is that both calls go through the same instruction addresses.

## Check it yourself

You need Python 3.10 or later, and:

- on Ubuntu 24.04, `sudo apt install git build-essential gawk rustup`
- on macOS, [rustup](https://rustup.rs) and `brew install bash coreutils findutils gnu-sed grep gawk`

Setup downloads Rattle's repository and compiles its proof checker, inside this folder, apart from what the Rust tools keep for themselves. That needs about 8 GB of memory and 2 GB of disk, and took 3 minutes here on 16 cores.

```sh
scripts/setup.sh     # fetches Rattle at a fixed commit and builds its proof checker
scripts/verify.py    # runs the checks shown below, in a few minutes
```

```
ok      the certificates have the bytes of the compiled library
ok      proved: X25519 key agreement is constant-time
ok              with no axioms, no gaps and nothing assumed
ok      proved: making a public key is constant-time
ok              with no axioms, no gaps and nothing assumed
ok      proved: a small example, and why the condition on the result is needed
ok              with no axioms, no gaps and nothing assumed
ok      key agreement: a copy of the certificate is accepted
ok      key agreement: refused if the code has another first byte
ok      key agreement: refused if it writes 31 bytes, not 32
ok      key agreement: refused if the secret key's address may differ too
ok      public key: a copy of the certificate is accepted
ok      public key: refused if the code has another first byte
ok      public key: refused if it writes 31 bytes, not 32
ok      public key: refused if the secret key's address may differ too
All as claimed, in 96 seconds.
```

"Nothing assumed" means that no step of the proof was skipped. The theorem still has its conditions. The last lines are there to show that the checker can say no: each "refused" is a certificate with one thing made false.

## Try your own code

The tool that found these two certificates is here too. It needs [Node.js](https://nodejs.org) 20.11 or later. Give it a program that Rattle compiled, and the name of a function:

```sh
node search/find.mjs program my::function my.antt    # looks for a certificate
scripts/verify.py program my.antt                    # checks it, and says what it claims
```

It doesn't know which values are secret. It works out which parameters have to be the same in both calls, and whether those are public is for you to judge. It can't handle all code, and code that uses the heap is mostly out of its reach. If it finds nothing, that doesn't show that a function leaks. The [guide](search/README.md) says how to read the answer.

## What it doesn't say

- **Nothing was timed.** The proof is about what the observer above can see. That is the usual model for constant-time code. It leaves out speculative execution (as in Spectre), power use, and anything else that the model doesn't have.
- **Some instructions are taken to be steady.** Multiplications are among them. All that this code uses on secrets are on [Intel's list](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/resources/data-operand-independent-timing-instructions.html) of instructions whose time doesn't depend on their data, or are the newer encodings (`vmovups`, `vxorps`) of ones that are, which I accept by analogy. Intel promises that only while a processor setting (DOITM) is on. The proof doesn't cover the setting.
- **It isn't proved that a call finishes without a fault.** What is proved is that if one call hits a fault, or a step whose result Rattle's description of the processor doesn't define, so does the other, at the same step. The claim ends there.
- **Only these two functions are covered here.** The library's third one, `scalarmult`, is covered where they call it, not for a program that calls it directly. Choosing and storing the secret key isn't part of the library.
- **It stops where the function returns.** `ecdh` also says whether the result is all zeros. What a caller does with that isn't covered.
- **It is about these bytes.** They come from my own build of the library, with the proofs of its correctness switched off, and with small extra functions added so that the compiler doesn't drop any as unused. Another build, or the same code inlined into a bigger program, needs its own certificate.
- **Nobody has audited this**, and Rattle itself is an unaudited research preview. Don't rely on it to protect anything.

## How it works

<picture>
  <source media="(max-width: 640px)" srcset="docs/images/how-it-works-mobile.svg">
  <img src="docs/images/how-it-works.svg" alt="The X25519 source is compiled. A certificate says, for each instruction, what must be the same whatever the key is. A script compares the bytes in the certificate with the compiled code, and the proof checker AnTT goes over every step. Together they give the claim." width="100%">
</picture>

A **certificate** lists, for every instruction, what two calls with different keys must have in common at that point. A small set of **checks** goes over that list. They are proved sound once, for all code: if they pass, the theorem holds under its conditions. So nobody has to trust the analysis in the certificate, or whatever wrote it. The parts of it that belong to the claim, such as what is public, are checked by [`scripts/audit.py`](scripts/audit.py). What the observer sees, and which instructions count as steady, are definitions for you to read: [`Watched.antt`](proof/src/Watched.antt) and [`Steady.antt`](proof/src/Steady.antt).

| | |
| --- | --- |
| [`proof/src/X25519.antt`](proof/src/X25519.antt) | the certificate for key agreement, and at the end the theorem about it (generated, 22,000 lines) |
| [`proof/src/PublicKey.antt`](proof/src/PublicKey.antt) | the same for making a public key |
| [`proof/src/`](proof/src) | the checker, its proof, and the step to Rattle's processor model |
| [`x25519/library.elf`](x25519/library.elf) | the compiled library |
| [`scripts/`](scripts) | setup, verification, and the comparison of the certificates with the library, with a test of that |
| [`search/`](search) | the tool that looks for certificates, with a [guide](search/README.md) |
| [`docs/PROOF.md`](docs/PROOF.md) | the theorem as AnTT reads it, a map of the proof, and what has to be trusted |

## About this project

I'm Jason Lovell, and I made this in my own time to learn how far proofs about compiled code can go. AI agents wrote most of the proofs, the scripts and the text, under my direction. That is one more reason to run the check instead of taking my word for it.

The proof checker can tell whether the proof holds. It can't tell whether I chose the right thing to prove, or described it well. If you find a mistake in either, please [open an issue](https://github.com/jlov7/rattle-constant-time/issues). I'd like to know.

## Credits

This builds on [Rattle and AnTT](https://github.com/anthropics/rattle) by Anthropic, [rattle-x25519](https://github.com/mikekelly/rattle-x25519) by Mike Kelly, and [HACL*](https://github.com/hacl-star/hacl-star), from which that library was ported. Proofs of constant time have been done for other languages and compilers for years, and [`docs/PROOF.md`](docs/PROOF.md#related-work) names the closest.

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

---

<sub>This is a personal research and development project. It is not affiliated with, endorsed by, or sponsored by my employer. Any views expressed are my own. It is also independent of Anthropic and of the authors of the projects it builds on.</sub>
