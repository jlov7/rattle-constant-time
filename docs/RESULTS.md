# The results in full

What is proved about each function, in words, with its conditions and exceptions. The [README](../README.md) has the short version, and the [proof guide](PROOF.md) has the theorems as the proof checker reads them.

"The observer" is someone who sees the address of every instruction, the address and size of every memory access, and the operands (the values worked on) of every instruction whose speed may depend on them.

- [X25519 key agreement](#x25519-key-agreement)
- [Ed448 signatures](#ed448-signatures)
- [ML-KEM-768 decapsulation](#ml-kem-768-decapsulation)
- [ML-KEM-768 encapsulation](#ml-kem-768-encapsulation)
- [ML-KEM-768, the receiver's whole operation](#ml-kem-768-the-receivers-whole-operation)
- [ML-KEM-768, making a key pair](#ml-kem-768-making-a-key-pair)
- [ML-KEM-1024, the same three steps](#ml-kem-1024-the-same-three-steps)
- [X25519MLKEM768, the server's half](#x25519mlkem768-the-servers-half)
- [X25519MLKEM768, the client's last step](#x25519mlkem768-the-clients-last-step)
- [X25519MLKEM768, the client's key pair](#x25519mlkem768-the-clients-key-pair)
- [X25519MLKEM768 inside a finished program](#x25519mlkem768-inside-a-finished-program)
- [ML-KEM without the extra assumption](#ml-kem-without-the-extra-assumption)
- [SHA3-256 of a whole message](#sha3-256-of-a-whole-message)
- [The steps of SHA-3 on their own](#the-steps-of-sha-3-on-their-own)
- [What all of these are about](#what-all-of-these-are-about)
- [Which instructions are taken to be steady](#which-instructions-are-taken-to-be-steady)
- [Which functions are covered](#which-functions-are-covered)

## X25519 key agreement

X25519 is a way for two computers to agree on a shared key, and it is widely used in secure web connections. Each side does two things with its secret key: it makes a public key to send, and it combines the secret key with the other side's public key.

The code for both is from Mike Kelly's [rattle-x25519](https://github.com/mikekelly/rattle-x25519), whose own proofs say that it computes the right answers. Its README says of constant time: "Not claimed". The functions are `secret_to_public` and `ecdh`. With all that they call, Rattle's compiler made 16 functions of them, 28,295 bytes.

For each of the two, AnTT, Rattle's proof checker, accepts this theorem:

> Call the function twice, from the same place and with the same pointers (where the keys and the result are in memory), but with **different secret keys**. For `ecdh`, the other side's public key may differ too. An observer who sees the address of every instruction, the address and size of every memory access, and the operands (the values worked on) of every instruction whose speed may depend on them, **sees exactly the same both times.**

Two conditions matter to a caller. The 32 bytes of the result must not land on the function's own working memory (its part of the stack), and the program must be loaded where ordinary programs are (below address 2^47). The rest are in [docs/PROOF.md](PROOF.md#what-it-assumes).

## Ed448 signatures

Ed448 is a way to sign a message, so that anyone can check who it came from and that nobody changed it. The signer has a secret key. From it comes a public key, for others to check with. If signing leaks the secret key, someone else can sign in that person's name.

The code is from Mike Kelly's [rattle-ed448](https://github.com/mikekelly/rattle-ed448). Its own proofs say that it computes what its specification of the standard (RFC 8032) says, and its README says of constant time: "Not claimed". The functions are `public_key` and `sign`. With all that they call, that is 22 functions, 30,572 bytes of compiled code. `sign` also takes a context, a label that says what the signature is for. It is often empty.

> Call `sign` twice, from the same place, with the same pointers and the same lengths of the message and the context, but with **different secret keys and different messages**. The contexts may differ too. The observer **sees exactly the same both times**, for a message of any length.

For `public_key` the same holds of two different secret keys. For `sign`, what the observer sees may depend on the two lengths. For both, it may depend on where things are in memory. The conditions are like those for X25519: the result, 57 bytes of public key or 114 of signature, must not land on the function's own part of the stack, and the program must be loaded where ordinary programs are. There is one more: the caller has to keep to the usual rule for where the stack starts (8 more than a multiple of 16), with enough room below. One function inside rounds its place on the stack, so there are four cases. Each has its own certificate, the list that the proof checker goes over, and one of the four always fits.

Signing mixes hashing, which is proved as for SHA3-256 below, with arithmetic like that of X25519. The [proof guide](PROOF.md#ed448) says how the two are joined.

## ML-KEM-768 decapsulation

ML-KEM is a newer standard for agreeing on a shared key, designed to hold up against quantum computers too. One side uses the other's public key to make a ciphertext, a locked box with the shared key in it. The other side opens it with its secret key. That step is called decapsulation.

It has a trap of its own. An attacker can send boxes that were tampered with, and learn about the secret key from how each one is received. So decapsulation doesn't say that a box was bad. It takes out what is inside, locks that up again in the same way, and compares the new box with the one that came. If they differ, it gives a key that is of no use to the sender, and doesn't say so. **Whether they differed must not show in the timing either.** (The proof is about what the code does. With a clock, I saw [a small difference on one processor model](../README.md#a-test-with-a-clock), and I can't say for certain that tampering doesn't show there.)

The code is from Mike Kelly's [rattle-mlkem](https://github.com/mikekelly/rattle-mlkem), which is ported from Microsoft's SymCrypt. Its proofs are about most of the building blocks, and whole decapsulation is tested against published examples. Its README says that the code avoids branches on secret data, and that reading the machine code of the comparison showed none there. It lists a mechanical check of where secrets go as not done, and says that Rattle makes no claim about timing.

The function is `decapsulate`, which is internal to the library. The public one, `decapsulate_768`, first has the key read in from its bytes. That step is covered [further down](#ml-kem-768-the-receivers-whole-operation). With all that `decapsulate` calls, it is 19 functions, 31,768 bytes of compiled code.

> Call the function twice, from the same place and with the same pointers, but with **different secret keys and different ciphertexts**, whether they belong together or not. The observer **sees exactly the same both times.**

What the observer sees may depend on where things are in memory, but not on whether the ciphertext was rejected.

The key has to be in the form that the library keeps in memory. Six of its bytes say that it is for ML-KEM-768 and has its secret part. Those six are public. All the rest may be secret. The ciphertext has to be 1,088 bytes, the size for ML-KEM-768. The other conditions are like those for Ed448: the 32 bytes of the result must not land on the function's own part of the stack, or on something that is taken to be public, the program must be loaded where ordinary programs are, and the stack must start where the usual rule has it, with about 20,600 bytes of room.

**This one, and encapsulation below, rest on one more assumption than the others.** The compiler used two instructions here, also on secrets, that Intel's list of steady instructions doesn't have: `andps` and `orps`. The list does have others that compute the same bits. I take the two to be steady as well, and `andnps`, a third of that kind that the rule I use allows, but Intel doesn't say so. Without that assumption, the proof checker refuses the certificate. [A small change to the compiler](#ml-kem-without-the-extra-assumption) makes it unnecessary.

## ML-KEM-768 encapsulation

This is the other side's step: making the locked box. The sender picks 32 random bytes, and both the shared key and the box are worked out from them and the receiver's public key. **Whoever learns those random bytes has the shared key**, so they must not show in the timing.

The proof covers the sender's whole operation, from the public key as it arrives to the finished box. The function is `bob_encapsulate` of the same library. It reads the key in, turns it away if a number in it is too large, and otherwise makes the box. The library's public function, `encapsulate_768`, does nothing in its source but fill in the sizes and call this one. My build has no `encapsulate_768` of its own, so the proof is about `bob_encapsulate`. With all that it calls, that is 22 functions, 38,074 bytes of compiled code.

> Call the function twice, from the same place, with the same pointers and the same public key, but with **different random bytes**. The observer **sees exactly the same both times.**

The key can be any 1,184 bytes, also ones that the function turns away. What the observer sees may depend on it, since a public key isn't secret. The sizes have to be those of ML-KEM-768. The other conditions are like those for decapsulation, here for both results, the shared key and the 1,088 bytes of the box, with about 42,300 bytes of room on the stack. The [proof guide](PROOF.md#ml-kem-768-the-senders-whole-operation) has them all. It rests on the same extra assumption about `andps`, `andnps` and `orps`. How the random bytes are made isn't part of this function, and they have to be good ones.

There is a second proof, about the step inside that makes the box, `encapsulate_ex` (16 functions, 27,006 bytes). It is for a program that has already read a key in and keeps it in the form that the library has in memory. Five bytes of the key have to say that it is for ML-KEM-768. All else about it may differ between the calls too.

## ML-KEM-768, the receiver's whole operation

This is all that the receiver does with a box, from the private key as bytes to the shared key. The function is `alice_decapsulate` of the same library. It reads the key in, checks it, and then opens the box as [above](#ml-kem-768-decapsulation). In its source, the library's public function, `decapsulate_768`, does nothing but fill in the sizes and call this one. My build has no `decapsulate_768` of its own, so the proof is about `alice_decapsulate`. With all that it calls, that is 24 functions, 42,470 bytes of compiled code.

The private key has the public key and its hash inside, 1,216 bytes that anyone may know. Those have to be the same in both calls. All else in it is secret.

**This claim has one exception in it.** The function checks whether a number in the secret part of the key is too large, and tells its caller if so. That only happens if the key is damaged or made up. A key that was made as it should be never has one. I wrote down that this check might show before I looked for a proof, and no other place turned out to need an exception.

> Call the function twice, from the same place and with the same pointers, with private keys that have the same public key in them, but with **different secrets and different boxes**. The observer **sees exactly the same both times**, or sees exactly the same up to that one check, where the two calls go different ways.

Two calls can really part there, and the proof checker has confirmed an example, with a damaged key. After that the theorem says nothing, also not about how much it shows. It may show which number was too large.

The theorem names a place in the compiled code, and that it is this check is my reading of the code. The same place is also used when the public part of the key is read in. That part is the same in both calls, so I expect no difference then, but the theorem doesn't rule it out.

The proof checker has followed two calls to their end. By my reading, the function turns the key away in both, so no example shows it opening a box. The other conditions are like those for [the sender's operation](#ml-kem-768-encapsulation), here for the 32 bytes of the result, with about 48,500 bytes of room on the stack. The [proof guide](PROOF.md#ml-kem-768-the-receivers-two-operations) has them all. It rests on the same extra assumption about `andps`, `andnps` and `orps`.

## ML-KEM-768, making a key pair

This comes first of all: the receiver makes a private key to keep and a public one to give away, both from 64 secret random bytes. The function is `alice_setup` of the same library, which the public `generate_768` calls with the sizes filled in. With all that it calls, that is 18 functions, 27,323 bytes of compiled code.

**This claim has one exception, and it is about something that isn't secret.** ML-KEM first stretches some of its random bytes into two halves. One, the public seed, becomes a part of the public key. The other has to stay secret. From the public seed, ML-KEM then builds a large table of numbers. How long that takes depends on the seed, and that is how ML-KEM is meant to work.

So the theorem has to say that the public seed may show and that nothing else does:

> Call the function twice, from the same place and with the same pointers, with **different random bytes**. Up to where the public seed is first read, the observer **sees exactly the same both times**. Now stop there, and give the second call the first one's public seed. All its other secrets may stay as different as they were. From there on, the observer **sees exactly the same again**, however long the calls go on.

The same is proved of [the client's key pair](#x25519mlkem768-the-clients-key-pair) in X25519MLKEM768, which makes an ML-KEM key pair as a part of its work. That section says why the theorem has this form, and what it leaves to my reading of the code. As there, the full claim is about the simpler of [Rattle's two descriptions of the processor](#what-all-of-these-are-about). The other conditions are like those above, here for the two results of 1,184 and 2,400 bytes, with about 42,400 bytes of room on the stack. The [proof guide](PROOF.md#ml-kem-768-the-receivers-two-operations) has them all. It rests on the same extra assumption about `andps`, `andnps` and `orps`.

## ML-KEM-1024, the same three steps

ML-KEM comes in three sizes. The larger ones are slower, and meant to be harder to break. This library has two of them, 768 and 1024. Both run the same compiled code: which one it is, is a number that the caller passes in. But the proofs above only hold for calls that ask for ML-KEM-768. A loop that is safe for one size could go wrong for the other.

So there are three more proofs, for calls that ask for ML-KEM-1024: making a key pair (`alice_setup`), making the box (`bob_encapsulate`) and opening it (`alice_decapsulate`). **They say the same as for ML-KEM-768, with the same two exceptions and no others.** The public seed may show when a key pair is made, and when a box is opened, the two calls may part at the check for a damaged key. I had written down beforehand that I wouldn't add a third. None turned up.

What is different is the sizes: 1,568 bytes for the public key and for the box, and 3,168 for the private key. Of the private key, the 1,600 bytes that anyone may know have to be the same in both calls when a box is opened. Otherwise the conditions, the room on the stack and the extra assumption about `andps`, `andnps` and `orps` are those above. For each of the three there is an example of calls that meet the conditions. None of them opens a box. By my reading, the function rejects the private key first, as above. In the example of making a box, it rejects the public key. No example follows the making of a key pair to its end, since checking that took more memory than the proof checker allows itself. So that the seed that may show is the one in the public key is my reading of the code here. For ML-KEM-768 an example shows it.

[The test with a clock](../README.md#a-test-with-a-clock) was only about ML-KEM-768. I haven't timed ML-KEM-1024. The steps inside, `decapsulate` and `encapsulate_ex`, have no proof here for this size on their own, for a program that calls them directly. The [proof guide](PROOF.md#ml-kem-1024) has the numbers.

## X25519MLKEM768, the server's half

X25519MLKEM768 does two key agreements at once, X25519 and ML-KEM-768, and joins the results. It is made for secure web connections (TLS 1.3). The shared key is meant to stay safe as long as one of the two holds.

The code is from Mike Kelly's [rattle-x25519mlkem768](https://github.com/mikekelly/rattle-x25519mlkem768), which puts their X25519 and ML-KEM libraries together. Its README says: "Constant time is not claimed".

The function is `server_respond`, which does all that a server does with what a client sent: the sender's whole ML-KEM operation from above, then X25519 with its own secret, and then its own public key. With all that it calls, that is 36 functions, 52,380 bytes of compiled code.

**This claim has an exception in it, and it is part of the theorem.** If X25519 gives all zeros, something is wrong with what the client sent, and TLS wants the connection refused. So the function checks for that, wipes its results and tells its caller. That check looks at something that comes from the secret, so in principle the code could go two ways here.

> Call the function twice, from the same place, with the same pointers and the same bytes from the client, but with **different X25519 secrets and different random bytes**. The observer **sees exactly the same both times**, or sees exactly the same up to that one check, where the two calls go different ways.

Nobody has to know beforehand which of the two it is. After such a parting the theorem says nothing. I don't think that two such calls can ever part: by the mathematics of the curve, whether the result is all zeros depends only on what the client sent, not on the secret. But that is an argument on paper, in the proof guide, which the proof checker hasn't seen.

What the observer sees may depend on what the client sent, which isn't secret. The other conditions are like those for encapsulation, here for the two results of 1,120 and 64 bytes, with about 44,700 bytes of room on the stack. Neither result may be written over what the client sent, or over a table of constants in the program, which has to be public. The [proof guide](PROOF.md#x25519mlkem768-where-two-calls-may-part) has the full list. It rests on the same extra assumption about `andps`, `andnps` and `orps`. How the secrets are made isn't part of this function, and they have to be good ones.

## X25519MLKEM768, the client's last step

The client starts the exchange. It makes a private key for each of the two methods, sends the public keys, and gets the server's answer. The function `client_finish` of the same library then works out the shared key: it opens the server's box with the ML-KEM key, and does X25519 with the other one. With all that it calls, that is 37 functions, 55,886 bytes of compiled code, the most of all the proofs here.

The ML-KEM private key has the public key and its hash inside, 1,216 bytes that anyone may know. Those have to be the same in both calls. All else in the private key is secret.

**This claim has two exceptions in it.** The function makes two checks on something that comes from a secret, and tells its caller when one fails:

| The check | When it fails |
| --- | --- |
| Is a number in the secret part of the ML-KEM key too large? | Only if the key is damaged or made up. A key that was made as it should be never has one. |
| Did X25519 give all zeros? | If the server sent one of a few bad values. TLS wants the connection refused then. |

> Call the function twice, from the same place and with the same pointers, with private keys that have the same ML-KEM public key in them, but with **different secrets and different answers from the server**. The observer **sees exactly the same both times**, or sees exactly the same up to one of those two checks, where the two calls go different ways.

Unlike for the server, two calls can really part here, and the proof checker has confirmed an example for each check. (The one for the second check uses a damaged key.) After such a parting the theorem says nothing, also not about how much it shows. With a damaged key it may show which number was too large.

The theorem names two places in the compiled code. That they are these two checks is my reading of the code. The first place is also used when the public part of the key is read in. That part is the same in both calls, so I expect no difference then, but the theorem doesn't rule it out. The other conditions are like those for the server, here for the 64 bytes of the result, with about 52,300 bytes of room on the stack. The [proof guide](PROOF.md#x25519mlkem768-where-two-calls-may-part) has them all. It rests on the same extra assumption about `andps`, `andnps` and `orps`.

## X25519MLKEM768, the client's key pair

This is how the exchange begins. The function `client_share` takes 96 random secret bytes and makes two things from them: a private key, which the client keeps, and a public one, which it sends. With all that it calls, that is 30 functions, 40,645 bytes of compiled code. With it, all three functions of this key exchange are covered here.

**This claim has one exception, and it is about something that isn't secret.** ML-KEM first stretches some of its random bytes into two halves. One half is called the public seed. The client sends it as a part of its public key, so anyone may know it. The other half has to stay secret. How long the next step takes depends on the public seed, and that is how ML-KEM is meant to work.

So the theorem has to say that the public seed may show and that nothing else does. It does so like this:

> Call the function twice, from the same place and with the same pointers, with **different secrets**. Up to where the public seed is first read, the observer **sees exactly the same both times**. Now swap the second call's public seed for the first one's, and leave everything else that it has made of its own secrets, or change that too. From there on, the observer **sees exactly the same again**, however long the calls go on.

It would have been easier to prove that two calls with the same public seed look the same. But both halves are stretched from the same random bytes, so two calls with the same public half would in practice have the same secret half too. That would say little about whether the secret half shows.

That those bytes are the public seed is my reading of the code. The proof checker knows them as the 32 bytes that one instruction reads. In an example that it has followed to the end, they are in what the client sends. This claim is about Rattle's simpler model of the processor. For the detailed one, it is only proved that two calls look the same up to where the public seed is read, and nothing useful about what comes after. The other conditions are like those for the server, here for the two results of 1,216 and 2,432 bytes, with about 46,100 bytes of room on the stack. The [proof guide](PROOF.md#the-clients-key-pair) has them all. It rests on the same extra assumption about `andps`, `andnps` and `orps`.

## X25519MLKEM768 inside a finished program

A library function that was checked on its own may look different in the program that uses it. The compiler can put one function into another, and then the proof no longer fits. So I looked at a finished program: the test driver that comes with rattle-x25519mlkem768, a small command-line tool that does all three steps above. I didn't write it. I compiled it with Rattle's own compiler, unchanged.

The client's two steps are there with the same instructions, at other places. A short script moves the published proofs to those places. The server's step is different: the compiler put another function into it, and it is about twice as long. That one needed a new search, and its own certificates. The proof checker accepts all of them. **For each of the three steps, the theorem in the program is the one for the library, with the same conditions, the same exceptions and no others.** The server's step may use up to 192 bytes more of the stack there. The assumption about `andps` and `orps` is the same too.

**This is about these three functions where they are in that program, not about the whole program.** Don't take the program as a whole to be constant-time. It takes the secrets as text and prints the shared ones, and nothing here covers that. I also haven't proved that it meets the conditions above when it calls the three, nor shown with examples that they can be met there, as I did for the library. And it is one program: another one needs its own check. [`scripts/finished.py`](../scripts/finished.py) can try to move the certificates to yours.

## ML-KEM without the extra assumption

All the results for ML-KEM and X25519MLKEM768 above take instructions to be steady that Intel doesn't list: `andps` and `orps`, and by the same rule `andnps`, which this code doesn't have. I wanted to know what it would take to do without that.

It takes a small change to Rattle's compiler. Intel's list has `pand`, `pandn` and `por`, which compute the same bits. With [a patch](../steady/compiler.patch), the compiler writes those instead, and `pxor` in place of a fourth of the same kind, `xorps`. I built the compiler with it, and compiled the library with ML-KEM and X25519MLKEM768 again, not the finished program. The new program differs from the old one in 296 instructions, each replaced by one of the same length, and in the ID that the build gives the file. All the proofs for this library then hold for the new code too, with the same conditions, and without that assumption.

**This is about a compiler that I changed, not the one that Rattle has.** Code from Rattle's own compiler still needs the assumption. The patch also changes Rattle's model of the processor, to say what the new bytes mean, and this result builds on the changed model. So the patch is one more thing to read before you believe it. I haven't checked all of the compiler's own proofs again with the patch. The rest of [what it doesn't say](../README.md#what-it-doesnt-say) holds here as well. In [the same earlier runs](../README.md#a-test-with-a-clock), the changed code still showed the small difference in time on the EPYC 9V74.

## SHA3-256 of a whole message

SHA-3 is a hash function: it turns a message of any length into a short fingerprint. It works the message into 200 bytes of memory, called the state, scrambling it whenever enough has gone in, and then copies the fingerprint out of there. If the message is secret, so is the state.

The code is from Mike Kelly's [rattle-sha3](https://github.com/mikekelly/rattle-sha3), which is ported from Microsoft's SymCrypt. Its own proofs say that it computes SHA-3 correctly, and its README says that it makes no claim about constant time.

The function `sha3_256` does the whole job in one call: it sets up the state, takes the message in, pads it, and writes out the 32 bytes of the fingerprint. With all that it calls, that is 6 functions, 3,773 bytes of compiled code. The theorem is:

> Call the function twice, from the same place, with the same pointers and the same length, but with **different messages**. The observer **sees exactly the same both times**, for a message of any length.

So what the observer sees may depend on how long the message is and on where things are in memory, but not on what the message says. The conditions are like those for X25519. The 32 bytes of the result must not land on the function's own part of the stack, and must not be somewhere that is taken to hold public data, as the result depends on the message. The program must be loaded where ordinary programs are. The [proof guide](PROOF.md#a-whole-hash) has the exact list.

What makes this harder than X25519 is that SHA-3 decides where to store the next piece of the message from a number that it keeps in memory, just behind the secret state. If that number were wrong, a piece of the message could land on something public. Here nobody has to promise that it is right: the function sets it itself, and the proof follows it from there to the end.

## The steps of SHA-3 on their own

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

The program must again be loaded where ordinary programs are. If the message overlaps the record, those bytes have to be the same in both calls. The state must not overlap the record, and nor must the buffer that `extract_lanes` writes to. All of these must fit in memory and be off the function's part of the stack. For taking a message in, the rule above must hold. And the record must not depend on a secret. The [proof guide](PROOF.md#ranges-the-steps-of-sha-3) has the exact list.

rattle-sha3's own proofs already ask callers for these rules, or for more, with one exception. After a result has been read out, a state may say that it is exactly full. `append` starts again from nothing then, but my theorem doesn't cover that call.

## What all of these are about

Rattle has a simple description of the processor, which its own compiler proof uses, and a detailed one. The full theorems are about the simple one. So is the result about what holds after a call to `append`. For the detailed one, what is proved is that both calls go through the same instruction addresses, for as long as the simple one says what happens, and where two calls may part, up to there.

## Which instructions are taken to be steady

Multiplications are among them. All the others that this code uses on secrets, with [one exception](#ml-kem-768-decapsulation), are on [Intel's list](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/resources/data-operand-independent-timing-instructions.html) of instructions whose time doesn't depend on their data, or are the newer encodings (`vmovups`, `vxorps`, `vmovss`) of ones that are, which I accept by analogy. The exception is `andps` and `orps` in ML-KEM and X25519MLKEM768 as Rattle compiles them, and [a changed compiler](#ml-kem-without-the-extra-assumption) does without those. Intel promises that only while a processor setting (DOITM) is on. The proof doesn't cover the setting.

## Which functions are covered

Only the eighteen functions above. Of ML-KEM, that is all three operations, for ML-KEM-768 and ML-KEM-1024. The library doesn't have ML-KEM-512. The steps inside, `decapsulate` and `encapsulate_ex`, are covered on their own only for ML-KEM-768, but the [guide to the search tool](../search/README.md#if-you-know-the-sizes) says how to make certificates for the other size. Of Ed448, checking a signature isn't. The public key and the signature are public then, but if your message is secret, nothing here says that checking it doesn't leak. Of SHA-3, that is SHA3-256 in one call, and the steps above. Its other sizes and SHAKE (other than where Ed448 or ML-KEM uses them), and `extract`, which gives the result out, for a program that calls it directly, aren't covered. So for a message that is fed in pieces, only `append` is covered, and not setting up the state, the padding, or reading the result. X25519's third function, `scalarmult`, is covered where the other two call it, not for a program that calls it directly. Choosing and storing the secret key isn't part of the X25519 library.
