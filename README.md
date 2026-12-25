<div align="center">
  <img src="docs/images/mark.svg" alt="" width="84" height="84">

# Constant time for compiled Rattle

**Machine-checked proofs that compiled cryptographic code goes through the same instructions and memory addresses whatever the secrets are. They cover the two things that X25519 does with a secret key, the two that Ed448 does, the two steps of ML-KEM-768 that agree on a shared key, and SHA3-256 of a whole message. They also cover the steps of X25519MLKEM768 in which the server and the client each work out the shared key, [up to one check](#x25519mlkem768-the-servers-half) for the server and [two](#x25519mlkem768-the-clients-last-step) for the client, and the first step, in which the client makes its keys, [but for one thing that it sends anyway](#x25519mlkem768-the-clients-key-pair).**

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

[Rattle](https://github.com/anthropics/rattle) is Anthropic's research language for software that is proved correct down to the bytes that run. Its [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md) says what its proofs don't cover, and timing is on that list. I wanted to see how far I could get with that one gap. The proofs here build on Rattle's own proof checker and models, and leave them unmodified, except in [one place](#ml-kem-without-the-extra-assumption) that says so.

## The result

### X25519 key agreement

X25519 is a way for two computers to agree on a shared key, and it is widely used in secure web connections. Each side does two things with its secret key: it makes a public key to send, and it combines the secret key with the other side's public key.

The code for both is from Mike Kelly's [rattle-x25519](https://github.com/mikekelly/rattle-x25519), whose own proofs say that it computes the right answers. Its README says of constant time: "Not claimed". The functions are `secret_to_public` and `ecdh`. With all that they call, Rattle's compiler made 16 functions of them, 28,295 bytes.

For each of the two, AnTT, Rattle's proof checker, accepts this theorem:

> Call the function twice, from the same place and with the same pointers (where the keys and the result are in memory), but with **different secret keys**. For `ecdh`, the other side's public key may differ too. An observer who sees the address of every instruction, the address and size of every memory access, and the operands (the values worked on) of every instruction whose speed may depend on them, **sees exactly the same both times.**

Two conditions matter to a caller. The 32 bytes of the result must not land on the function's own working memory (its part of the stack), and the program must be loaded where ordinary programs are (below address 2^47). The rest are in [docs/PROOF.md](docs/PROOF.md#what-it-assumes).

### Ed448 signatures

Ed448 is a way to sign a message, so that anyone can check who it came from and that nobody changed it. The signer has a secret key. From it comes a public key, for others to check with. If signing leaks the secret key, someone else can sign in that person's name.

The code is from Mike Kelly's [rattle-ed448](https://github.com/mikekelly/rattle-ed448). Its own proofs say that it computes what its specification of the standard (RFC 8032) says, and its README says of constant time: "Not claimed". The functions are `public_key` and `sign`. With all that they call, that is 22 functions, 30,572 bytes of compiled code. `sign` also takes a context, a label that says what the signature is for. It is often empty.

> Call `sign` twice, from the same place, with the same pointers and the same lengths of the message and the context, but with **different secret keys and different messages**. The contexts may differ too. The observer **sees exactly the same both times**, for a message of any length.

For `public_key` the same holds of two different secret keys. For `sign`, what the observer sees may depend on the two lengths. For both, it may depend on where things are in memory. The conditions are like those for X25519: the result, 57 bytes of public key or 114 of signature, must not land on the function's own part of the stack, and the program must be loaded where ordinary programs are. There is one more: the caller has to keep to the usual rule for where the stack starts (8 more than a multiple of 16), with enough room below. One function inside rounds its place on the stack, so there are four cases. Each has its own certificate, the list that the proof checker goes over, and one of the four always fits.

Signing mixes hashing, which is proved as for SHA3-256 below, with arithmetic like that of X25519. The [proof guide](docs/PROOF.md#ed448) says how the two are joined.

### ML-KEM-768 decapsulation

ML-KEM is a newer standard for agreeing on a shared key, designed to hold up against quantum computers too. One side uses the other's public key to make a ciphertext, a locked box with the shared key in it. The other side opens it with its secret key. That step is called decapsulation.

It has a trap of its own. An attacker can send boxes that were tampered with, and learn about the secret key from how each one is received. So decapsulation doesn't say that a box was bad. It takes out what is inside, locks that up again in the same way, and compares the new box with the one that came. If they differ, it gives a key that is of no use to the sender, and doesn't say so. **Whether they differed must not show in the timing either.** (The proof is about what the code does. With a clock, I saw [a small difference on one processor model](#a-test-with-a-clock), and I can't say for certain that tampering doesn't show there.)

The code is from Mike Kelly's [rattle-mlkem](https://github.com/mikekelly/rattle-mlkem), which is ported from Microsoft's SymCrypt. Its proofs are about most of the building blocks, and whole decapsulation is tested against published examples. Its README says that the code avoids branches on secret data, and that reading the machine code of the comparison showed none there. It lists a mechanical check of where secrets go as not done, and says that Rattle makes no claim about timing.

The function is `decapsulate`, which is internal to the library. The public one, `decapsulate_768`, first reads the key in from its bytes and then calls it. **That first step isn't covered.** With all that `decapsulate` calls, it is 19 functions, 31,768 bytes of compiled code.

> Call the function twice, from the same place and with the same pointers, but with **different secret keys and different ciphertexts**, whether they belong together or not. The observer **sees exactly the same both times.**

What the observer sees may depend on where things are in memory, but not on whether the ciphertext was rejected.

The key has to be in the form that the library keeps in memory. Six of its bytes say that it is for ML-KEM-768 and has its secret part. Those six are public. All the rest may be secret. The ciphertext has to be 1,088 bytes, the size for ML-KEM-768. The other conditions are like those for Ed448: the 32 bytes of the result must not land on the function's own part of the stack, or on something that is taken to be public, the program must be loaded where ordinary programs are, and the stack must start where the usual rule has it, with about 20,600 bytes of room.

**This one, and encapsulation below, rest on one more assumption than the others.** The compiler used two instructions here, also on secrets, that Intel's list of steady instructions doesn't have: `andps` and `orps`. The list does have others that compute the same bits. I take the two to be steady as well, and `andnps`, a third of that kind that the rule I use allows, but Intel doesn't say so. Without that assumption, the proof checker refuses the certificate. [A small change to the compiler](#ml-kem-without-the-extra-assumption) makes it unnecessary.

### ML-KEM-768 encapsulation

This is the other side's step: making the locked box. The sender picks 32 random bytes, and both the shared key and the box are worked out from them and the receiver's public key. **Whoever learns those random bytes has the shared key**, so they must not show in the timing.

The proof covers the sender's whole operation, from the public key as it arrives to the finished box. The function is `bob_encapsulate` of the same library. It reads the key in, turns it away if a number in it is too large, and otherwise makes the box. The library's public function, `encapsulate_768`, does nothing in its source but fill in the sizes and call this one. My build has no `encapsulate_768` of its own, so the proof is about `bob_encapsulate`. With all that it calls, that is 22 functions, 38,074 bytes of compiled code.

> Call the function twice, from the same place, with the same pointers and the same public key, but with **different random bytes**. The observer **sees exactly the same both times.**

The key can be any 1,184 bytes, also ones that the function turns away. What the observer sees may depend on it, since a public key isn't secret. The sizes have to be those of ML-KEM-768. The other conditions are like those for decapsulation, here for both results, the shared key and the 1,088 bytes of the box, with about 42,300 bytes of room on the stack. The [proof guide](docs/PROOF.md#ml-kem-768-the-senders-whole-operation) has them all. It rests on the same extra assumption about `andps`, `andnps` and `orps`. How the random bytes are made isn't part of this function, and they have to be good ones.

There is a second proof, about the step inside that makes the box, `encapsulate_ex` (16 functions, 27,006 bytes). It is for a program that has already read a key in and keeps it in the form that the library has in memory. Five bytes of the key have to say that it is for ML-KEM-768. All else about it may differ between the calls too.

### X25519MLKEM768, the server's half

X25519MLKEM768 does two key agreements at once, X25519 and ML-KEM-768, and joins the results. It is made for secure web connections (TLS 1.3). The shared key is meant to stay safe as long as one of the two holds.

The code is from Mike Kelly's [rattle-x25519mlkem768](https://github.com/mikekelly/rattle-x25519mlkem768), which puts his X25519 and ML-KEM libraries together. Its README says: "Constant time is not claimed".

The function is `server_respond`, which does all that a server does with what a client sent: the sender's whole ML-KEM operation from above, then X25519 with its own secret, and then its own public key. With all that it calls, that is 36 functions, 52,380 bytes of compiled code.

**This claim has an exception in it, and it is part of the theorem.** If X25519 gives all zeros, something is wrong with what the client sent, and TLS wants the connection refused. So the function checks for that, wipes its results and tells its caller. That check looks at something that comes from the secret, so in principle the code could go two ways here.

> Call the function twice, from the same place, with the same pointers and the same bytes from the client, but with **different X25519 secrets and different random bytes**. The observer **sees exactly the same both times**, or sees exactly the same up to that one check, where the two calls go different ways.

Nobody has to know beforehand which of the two it is. After such a parting the theorem says nothing. I don't think that two such calls can ever part: by the mathematics of the curve, whether the result is all zeros depends only on what the client sent, not on the secret. But that is an argument on paper, in the proof guide, which the proof checker hasn't seen.

What the observer sees may depend on what the client sent, which isn't secret. The other conditions are like those for encapsulation, here for the two results of 1,120 and 64 bytes, with about 44,700 bytes of room on the stack. Neither result may be written over what the client sent, or over a table of constants in the program, which has to be public. The [proof guide](docs/PROOF.md#x25519mlkem768-where-two-calls-may-part) has the full list. It rests on the same extra assumption about `andps`, `andnps` and `orps`. How the secrets are made isn't part of this function, and they have to be good ones.

### X25519MLKEM768, the client's last step

The client starts the exchange. It makes a private key for each of the two methods, sends the public keys, and gets the server's answer. The function `client_finish` of the same library then works out the shared key: it opens the server's box with the ML-KEM key, and does X25519 with the other one. With all that it calls, that is 37 functions, 55,886 bytes of compiled code, the most of all the proofs here.

The ML-KEM private key has the public key and its hash inside, 1,216 bytes that anyone may know. Those have to be the same in both calls. All else in the private key is secret.

**This claim has two exceptions in it.** The function makes two checks on something that comes from a secret, and tells its caller when one fails:

| The check | When it fails |
| --- | --- |
| Is a number in the secret part of the ML-KEM key too large? | Only if the key is damaged or made up. A key that was made as it should be never has one. |
| Did X25519 give all zeros? | If the server sent one of a few bad values. TLS wants the connection refused then. |

> Call the function twice, from the same place and with the same pointers, with private keys that have the same ML-KEM public key in them, but with **different secrets and different answers from the server**. The observer **sees exactly the same both times**, or sees exactly the same up to one of those two checks, where the two calls go different ways.

Unlike for the server, two calls can really part here, and the proof checker has confirmed an example for each check. (The one for the second check uses a damaged key.) After such a parting the theorem says nothing, also not about how much it shows. With a damaged key it may show which number was too large.

The theorem names two places in the compiled code. That they are these two checks is my reading of the code. The other conditions are like those for the server, here for the 64 bytes of the result, with about 52,300 bytes of room on the stack. The [proof guide](docs/PROOF.md#x25519mlkem768-where-two-calls-may-part) has them all. It rests on the same extra assumption about `andps`, `andnps` and `orps`.

### X25519MLKEM768, the client's key pair

This is how the exchange begins. The function `client_share` takes 96 random secret bytes and makes two things from them: a private key, which the client keeps, and a public one, which it sends. With all that it calls, that is 30 functions, 40,645 bytes of compiled code. With it, all three functions of this key exchange are covered here.

**This claim has one exception, and it is about something that isn't secret.** ML-KEM first stretches some of its random bytes into two halves. One half is called the public seed. The client sends it as a part of its public key, so anyone may know it. The other half has to stay secret. How long the next step takes depends on the public seed, and that is how ML-KEM is meant to work.

So the theorem has to say that the public seed may show and that nothing else does. It does so like this:

> Call the function twice, from the same place and with the same pointers, with **different secrets**. Up to where the public seed is first read, the observer **sees exactly the same both times**. Now swap the second call's public seed for the first one's, and leave everything else that it has made of its own secrets, or change that too. From there on, the observer **sees exactly the same again**, however long the calls go on.

It would have been easier to prove that two calls with the same public seed look the same. But both halves are stretched from the same random bytes, so two calls with the same public half would in practice have the same secret half too. That would say little about whether the secret half shows.

That those bytes are the public seed is my reading of the code. The proof checker knows them as the 32 bytes that one instruction reads. In an example that it has followed to the end, they are in what the client sends. This claim is about Rattle's simpler model of the processor. For the detailed one, it is only proved that two calls look the same up to where the public seed is read, and nothing useful about what comes after. The other conditions are like those for the server, here for the two results of 1,216 and 2,432 bytes, with about 46,100 bytes of room on the stack. The [proof guide](docs/PROOF.md#the-clients-key-pair) has them all. It rests on the same extra assumption about `andps`, `andnps` and `orps`.

### X25519MLKEM768 inside a finished program

A library function that was checked on its own may look different in the program that uses it. The compiler can put one function into another, and then the proof no longer fits. So I looked at a finished program: the test driver that comes with rattle-x25519mlkem768, a small command-line tool that does all three steps above. I didn't write it. I compiled it with Rattle's own compiler, unchanged.

The client's two steps are there with the same instructions, at other places. A short script moves the published proofs to those places. The server's step is different: the compiler put another function into it, and it is about twice as long. That one needed a new search, and its own certificates. The proof checker accepts all of them. **For each of the three steps, the theorem in the program is the one for the library, with the same conditions, the same exceptions and no others.** The server's step may use up to 192 bytes more of the stack there. The assumption about `andps` and `orps` is the same too.

**This is about these three functions where they are in that program, not about the whole program.** Don't take the program as a whole to be constant-time. It takes the secrets as text and prints the shared ones, and nothing here covers that. I also haven't proved that it meets the conditions above when it calls the three, nor shown with examples that they can be met there, as I did for the library. And it is one program: another one needs its own check. [`scripts/finished.py`](scripts/finished.py) can try to move the certificates to yours.

### ML-KEM without the extra assumption

All the results for ML-KEM and X25519MLKEM768 above take instructions to be steady that Intel doesn't list: `andps` and `orps`, and by the same rule `andnps`, which this code doesn't have. I wanted to know what it would take to do without that.

It takes a small change to Rattle's compiler. Intel's list has `pand`, `pandn` and `por`, which compute the same bits. With [a patch](steady/compiler.patch), the compiler writes those instead, and `pxor` in place of a fourth of the same kind, `xorps`. I built the compiler with it, and compiled the library with ML-KEM and X25519MLKEM768 again, not the finished program. The new program differs from the old one in 296 instructions, each replaced by one of the same length, and in the ID that the build gives the file. All the proofs for this library then hold for the new code too, with the same conditions, and without that assumption.

**This is about a compiler that I changed, not the one that Rattle has.** Code from Rattle's own compiler still needs the assumption. The patch also changes Rattle's model of the processor, to say what the new bytes mean, and this result builds on the changed model. So the patch is one more thing to read before you believe it. I haven't checked all of the compiler's own proofs again with the patch. The rest of [what it doesn't say](#what-it-doesnt-say) holds here as well. In [the same earlier runs](#a-test-with-a-clock), the changed code still showed the small difference in time on the EPYC 9V74.

### SHA3-256 of a whole message

SHA-3 is a hash function: it turns a message of any length into a short fingerprint. It works the message into 200 bytes of memory, called the state, scrambling it whenever enough has gone in, and then copies the fingerprint out of there. If the message is secret, so is the state.

The code is from Mike Kelly's [rattle-sha3](https://github.com/mikekelly/rattle-sha3), which is ported from Microsoft's SymCrypt. Its own proofs say that it computes SHA-3 correctly, and its README says that it makes no claim about constant time.

The function `sha3_256` does the whole job in one call: it sets up the state, takes the message in, pads it, and writes out the 32 bytes of the fingerprint. With all that it calls, that is 6 functions, 3,773 bytes of compiled code. The theorem is:

> Call the function twice, from the same place, with the same pointers and the same length, but with **different messages**. The observer **sees exactly the same both times**, for a message of any length.

So what the observer sees may depend on how long the message is and on where things are in memory, but not on what the message says. The conditions are like those for X25519. The 32 bytes of the result must not land on the function's own part of the stack, and must not be somewhere that is taken to hold public data, as the result depends on the message. The program must be loaded where ordinary programs are. The [proof guide](docs/PROOF.md#a-whole-hash) has the exact list.

What makes this harder than X25519 is that SHA-3 decides where to store the next piece of the message from a number that it keeps in memory, just behind the secret state. If that number were wrong, a piece of the message could land on something public. Here nobody has to promise that it is right: the function sets it itself, and the proof follows it from there to the end.

### The steps of SHA-3 on their own

A program can also feed SHA-3 a message in pieces. Then the state belongs to the caller, and the proof needs a promise from the caller about it. That is covered for `append`, the function that takes a message in, or the next piece of one, **of any length**. Four steps inside the library are covered on their own too. Three of them do part of what `append` does:

- `append_lanes` puts eight-byte words of the message into the state, as many as it is asked for.
- `append_bytes` puts in any number of bytes that there is still room for.
- `append_byte` puts in a single byte.
- `extract_lanes` copies eight-byte words of the result out of the state.

Only part of the state is used at a time. When that part is full, or has all been given out, the state is scrambled and the work goes on. With the function that scrambles, the five are 2,854 bytes of compiled code.

Each of these decides what to do next from a value that it reads from memory. A record of how far it has got is kept outside the secret bytes (except for `append_byte`, right beside them). Depending on it, the code takes one path or another, or stores in one place or another. The proof has to be told that this record is public, and to show that no secret is ever written there.

For taking a message in, that is the hard part, because the record also says **where the next piece goes**. If it said too much, a piece of a secret message would land on whatever comes after the state, such as the record itself. So the proof needs a rule from the caller, about the record as it is when the function is called:

| | |
| --- | --- |
| `append` | Less has gone in than the amount at which the state is scrambled. That amount is in the record too. It is at most 200 bytes, and a multiple of 8. |
| `append_lanes` | The same, and what has gone in is a multiple of 8 as well. |
| `append_bytes` | Less than 200 bytes have gone in, and all the bytes that are passed in this call fit in what is left of the 200. |
| `append_byte` | Less than 200 bytes have gone in. |

From there, the proof follows the record through the code. For `append` it also follows how much of the message is left. The function takes a few single bytes, then as many whole words as it can, and then the rest. That the rest fits is only so because fewer than 8 bytes are left by then.

A long message goes in piece by piece, with one call to `append` after another. So it is also proved that when a call to `append` returns, the rule holds again. The caller has to make sure of the rule only before the first call, as long as nothing else changes the record in between. The other conditions, below, are still needed for every call.

> Call the function twice, from the same place, with the same pointers, the same length and the same record of how far it has got, but with **different states**, and for the four that take a message in with **different messages** too. The observer **sees exactly the same both times**, for any length that the rule above allows. For `append`, that is any length at all.

The program must again be loaded where ordinary programs are. If the message overlaps the record, those bytes have to be the same in both calls. The state must not overlap the record, and nor must the buffer that `extract_lanes` writes to. All of these must fit in memory and be off the function's part of the stack. For taking a message in, the rule above must hold. And the record must not depend on a secret. The [proof guide](docs/PROOF.md#ranges-the-steps-of-sha-3) has the exact list.

rattle-sha3's own proofs already ask callers for these rules, or for more, with one exception. After a result has been read out, a state may say that it is exactly full. `append` starts again from nothing then, but my theorem doesn't cover that call.

### What all of these are about

Rattle has a simple description of the processor, which its own compiler proof uses, and a detailed one. The full theorems are about the simple one. So is the result about what holds after a call to `append`. For the detailed one, what is proved is that both calls go through the same instruction addresses, for as long as the simple one says what happens, and for X25519MLKEM768 up to where they part.

## A test with a clock

The proofs are about what an observer can see, not about time. So I also timed two of the functions on real processors: `ecdh` of X25519 and `decapsulate` of ML-KEM-768, the same bytes that the proofs are about. This is an experiment, not a proof. It can find a difference, but it can't show that there is none.

**For X25519 it found nothing. For ML-KEM it found a small difference on one processor model, AMD's EPYC 9V74.**

The test calls a function 500,000 times. Each call gets one of two inputs, or kinds of input, in random order, and then a standard statistical test (Welch's t, used in the way of [dudect](https://eprint.iacr.org/2016/1123)) asks whether the times tell the two apart. A score of 4.5 or more counts as a difference. I fixed that limit before I measured anything. These are the highest scores on 16 of GitHub's machines, all that ran this test in two runs ([one](https://github.com/jlov7/rattle-constant-time/actions/runs/51782081210), [two](https://github.com/jlov7/rattle-constant-time/actions/runs/51782286731)):

| Processor | Machines | X25519 | ML-KEM-768 |
| --- | --- | --- | --- |
| AMD EPYC 9V74 | 2 | 3.1 | **23.2** |
| AMD EPYC 7763 | 5 | 3.3 | 3.0 |
| AMD EPYC 9V45 | 4 | 4.4 | 3.1 |
| Intel Xeon, three models | 5 | 2.9 | 2.8 |

On the EPYC 9V74, the time of ML-KEM depended slightly on the key and the box: about 2 to 10 ticks of the processor's clock on average, in a call of about 65,000. It showed for some pairs of keys and not for others. In [earlier runs](https://github.com/jlov7/rattle-constant-time/actions/runs/51780218729) with a test made for the purpose, it started where the message that comes out of the box first goes into the hash. The arithmetic with the secret key comes before that, and showed nothing. The message is secret too, though: the shared key is worked out from it. I don't know the cause, or whether anyone could use it. The proof doesn't rule it out, because it isn't about time. Nor do I know that it has to do with this library in particular: the same step, on the same processor, may do this in other code. A genuine box and a tampered one couldn't be told apart on any of the 16. But the two EPYC 9V74 only ran an older, rougher form of that comparison, and two still earlier runs on that model had flagged it, with scores of 5.3 and 4.9. So I can't rule it out there.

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

Setup downloads Rattle's repository and compiles its proof checker, inside this folder, apart from what the Rust tools keep for themselves. That needs about 8 GB of memory and 2 GB of disk. Verifying takes up to 12 GB for one of the largest checks, or 8 GB where there is less, and runs more of them side by side if there is room. Setup took 3 minutes here on 16 cores with 48 GB. Verifying took about 1 hour 40 minutes with one check at a time, and takes less where several fit side by side. With 4 cores, allow three and a half hours for it. With one check at a time, `steady.py` took about an hour and `finished.py` about 20 minutes.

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

The tool that found the certificates for X25519, and for two of the three ML-KEM functions, is here too. It needs [Node.js](https://nodejs.org) 20.11 or later. Give it a program that Rattle compiled, and the name of a function:

```sh
node search/find.mjs program my::function my.antt    # looks for a certificate
scripts/verify.py program my.antt                    # checks it, and says what it claims
```

It doesn't know which values are secret. It works out which parameters have to be the same in both calls, and whether those are public is for you to judge. It can't handle all code, and code that uses the heap is mostly out of its reach. It finds the certificates for X25519 by itself, and those for `decapsulate` and `encapsulate_ex` if you [tell it the public sizes](search/README.md#if-you-know-the-sizes). With the sizes of ML-KEM-1024 it found certificates for that too, which the proof checker accepts. Those for SHA-3, for Ed448, for the sender's whole ML-KEM operation and for X25519MLKEM768 came from versions that aren't ready to share yet, and this one can't find them. For the functions that take a message in, I also had to say by hand what the rule is, for `sha3_256` and `sign` where on the stack the state is, and for X25519MLKEM768 at which places two calls may part. That takes nothing from the proofs, which don't rely on the tool. If the tool finds nothing, that doesn't show that a function leaks. The [guide](search/README.md) says how to read the answer.

## What it doesn't say

- **The proof isn't about time.** It is about what the observer above can see. I timed two of the functions as well, as [a test](#a-test-with-a-clock), and on one processor model the time of ML-KEM depended slightly on its input. That is the usual model for constant-time code. It leaves out speculative execution (as in Spectre), power use, and anything else that the model doesn't have.
- **Some instructions are taken to be steady.** Multiplications are among them. All the others that this code uses on secrets, with [one exception](#ml-kem-768-decapsulation), are on [Intel's list](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/resources/data-operand-independent-timing-instructions.html) of instructions whose time doesn't depend on their data, or are the newer encodings (`vmovups`, `vxorps`, `vmovss`) of ones that are, which I accept by analogy. The exception is `andps` and `orps` in ML-KEM and X25519MLKEM768 as Rattle compiles them, and [a changed compiler](#ml-kem-without-the-extra-assumption) does without those. Intel promises that only while a processor setting (DOITM) is on. The proof doesn't cover the setting.
- **It isn't proved that a call finishes without a fault.** What is proved is that if one call hits a fault (for X25519MLKEM768, before the two part), or a step whose result Rattle's description of the processor doesn't define, so does the other, at the same step. The claim ends there.
- **Only these sixteen functions are covered.** Of ML-KEM, making a key is covered only as a part of `client_share`, and not covered is reading a secret key in from its bytes, which the public `decapsulate_768` does first. The other sizes aren't part of the proof here, but the [guide to the search tool](search/README.md#if-you-know-the-sizes) says how to make certificates for ML-KEM-1024. Of Ed448, checking a signature isn't. The public key and the signature are public then, but if your message is secret, nothing here says that checking it doesn't leak. Of SHA-3, that is SHA3-256 in one call, and the steps above. Its other sizes and SHAKE (other than where Ed448 or ML-KEM uses them), and `extract`, which gives the result out, for a program that calls it directly, aren't covered. So for a message that is fed in pieces, only `append` is covered, and not setting up the state, the padding, or reading the result. X25519's third function, `scalarmult`, is covered where the other two call it, not for a program that calls it directly. Choosing and storing the secret key isn't part of the X25519 library.
- **It stops where the function returns**, or where Rattle's own check finds that the stack is used up. `ecdh` also says whether the result is all zeros. What a caller does with that isn't covered.
- **It is about these bytes.** They come from my own builds of the libraries, with the proofs of their correctness switched off, and with small extra functions added so that the compiler doesn't drop any as unused. Another build, or the same code inlined into a bigger program, needs its own certificate. I did that for [one finished program](#x25519mlkem768-inside-a-finished-program), and only for X25519MLKEM768.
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
| [`proof/src/X25519.antt`](proof/src/X25519.antt) | the certificate for key agreement, and at the end the theorem about it (generated, 22,000 lines) |
| [`proof/src/PublicKey.antt`](proof/src/PublicKey.antt) | the same for making a public key |
| `Ed448Key8`, `24`, `40`, `56`, and `Ed448Sign8`, `24`, `40`, `56` | the same for Ed448, one for each way that the stack can lie (up to 101,000 lines each) |
| [`Ed448KeyExample.antt`](proof/src/Ed448KeyExample.antt), [`Ed448SignExample.antt`](proof/src/Ed448SignExample.antt) | that one of the four fits wherever a caller that keeps to the rules has its stack, and calls that meet the conditions |
| `MlKem8`, `24`, `40`, `56`, and [`MlKemExample.antt`](proof/src/MlKemExample.antt) | the same for ML-KEM-768 decapsulation, and one call followed from beginning to end |
| `MlKemEncaps8`, `24`, `40`, `56`, and [`MlKemEncapsExample.antt`](proof/src/MlKemEncapsExample.antt) | the same for the step that makes the box |
| `MlKemSend8`, `24`, `40`, `56`, and [`MlKemSendExample.antt`](proof/src/MlKemSendExample.antt) | the same for the sender's whole operation |
| `Server8`, `24`, `40`, `56`, and [`ServerExample.antt`](proof/src/ServerExample.antt) | the same for the server's half of X25519MLKEM768, up to one check |
| `Client8`, `24`, `40`, `56`, and [`ClientExample.antt`](proof/src/ClientExample.antt) | the same for the client's last step, up to two checks, and calls that part at each |
| `ClientKeys8`, `24`, `40`, `56`, and [`ClientKeysExample.antt`](proof/src/ClientKeysExample.antt) | the same for the client's key pair, that nothing but the public seed shows, and a call that is followed to its end |
| [`Hash.antt`](proof/src/Hash.antt) | the same for SHA3-256 of a whole message (23,800 lines) |
| [`Append.antt`](proof/src/Append.antt), [`AppendLanes.antt`](proof/src/AppendLanes.antt), [`AppendByte.antt`](proof/src/AppendByte.antt), [`AppendBytes.antt`](proof/src/AppendBytes.antt), [`ExtractLanes.antt`](proof/src/ExtractLanes.antt) | the same for the steps of SHA-3 |
| [`AppendReturned.antt`](proof/src/AppendReturned.antt) | what holds when a call of `append` has returned, so that another can follow |
| [`proof/src/`](proof/src) | the checker, its proof, and the step to Rattle's processor model |
| [`x25519/library.elf`](x25519/library.elf), [`ed448/library.elf`](ed448/library.elf), [`mlkem/library.elf`](mlkem/library.elf), [`sha3/library.elf`](sha3/library.elf) | the compiled libraries |
| [`finished/`](finished) | a finished program, and the certificates for the server's step in it |
| [`steady/`](steady) | the patch for Rattle's compiler, and the library that the changed compiler makes |
| [`timing/`](timing) | the test with a clock |
| [`scripts/`](scripts) | setup, verification, and the comparison of the certificates with the libraries, with a test of that |
| [`search/`](search) | the tool that looks for certificates, with a [guide](search/README.md) |
| [`docs/PROOF.md`](docs/PROOF.md) | the theorem as AnTT reads it, a map of the proof, and what has to be trusted |

## About this project

I'm Jason Lovell, and I made this in my own time to learn how far proofs about compiled code can go. AI agents wrote most of the proofs, the scripts and the text, under my direction. That is one more reason to run the check instead of taking my word for it.

The proof checker can tell whether the proof holds. It can't tell whether I chose the right thing to prove, or described it well. If you find a mistake in either, please [open an issue](https://github.com/jlov7/rattle-constant-time/issues). I'd like to know.

## Credits

This builds on [Rattle and AnTT](https://github.com/anthropics/rattle) by Anthropic, [rattle-x25519](https://github.com/mikekelly/rattle-x25519), [rattle-ed448](https://github.com/mikekelly/rattle-ed448), [rattle-mlkem](https://github.com/mikekelly/rattle-mlkem), [rattle-x25519mlkem768](https://github.com/mikekelly/rattle-x25519mlkem768) and [rattle-sha3](https://github.com/mikekelly/rattle-sha3) by Mike Kelly, and [HACL*](https://github.com/hacl-star/hacl-star), [fiat-crypto](https://github.com/mit-plv/fiat-crypto) and [SymCrypt](https://github.com/microsoft/SymCrypt), from which those libraries, or parts of them, were ported. Proofs of constant time have been done for other languages and compilers for years, and [`docs/PROOF.md`](docs/PROOF.md#related-work) names the closest.

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

---

<sub>This is a personal research and development project. It is not affiliated with, endorsed by, or sponsored by my employer. Any views expressed are my own. It is also independent of Anthropic and of the authors of the projects it builds on.</sub>
