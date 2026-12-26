# The search tool

This looks for a certificate that a compiled Rattle function is constant-time. You don't have to trust it: `scripts/verify.py` has AnTT check what it finds.

You need [Node.js](https://nodejs.org) 20.11 or later. The tool has no other dependencies, and it reads the program without running it. To check what it finds, run [`scripts/setup.sh`](../README.md#check-it-yourself) once.

```sh
node search/find.mjs program                          # lists the functions, with their addresses
node search/find.mjs program my::function my.antt     # looks for a certificate for one
scripts/verify.py program my.antt                     # checks it, and says what it claims
```

The program has to be an x86-64 executable from Rattle's compiler, with its symbols. A function that the compiler inlined everywhere isn't in it. A function that rounds its stack pointer gets four certificates, `my-8.antt` to `my-56.antt`, one for each way that the stack can lie when it is called. All four have to pass. The tool prints the command.

You can try this on the library here:

```sh
node search/find.mjs x25519/library.elf x25519::curve25519_51::scalarmult scalarmult.antt
scripts/verify.py x25519/library.elf scalarmult.antt
```

## If you know the sizes

Some code has loops and lengths that hang on public numbers, such as which size of ML-KEM a key is for. If you know those numbers, say them, and the tool follows every loop turn by turn. Any of these three options turns this on:

```sh
node search/find.mjs mlkem/library.elf mlkem::encapsulate_ex encapsulate.antt \
  --number rcx=32 --number r9=1088 \
  --byte rdi+1=3 --byte rdi+2=2 --byte rdi+3=2 --byte rdi+4=10 --byte rdi+5=4 \
  --keep-loops keccak::keccak_permute_textbook
```

- `--number r9=1088` says that a parameter holds this number.
- `--byte rdi+1=3` says that the byte in memory one past where `rdi` points holds this number. For a longer number, say each of its bytes, the lowest first.
- `--keep-loops NAME` leaves the loops of one function as loops. Use it for a function that is called often and whose loops need no numbers from outside, here the scrambling step of SHA-3. Without it there are more steps to go over, and there can be too many.

Numbers are decimal.

The theorem then speaks only of calls where all of these numbers hold, and `verify.py` prints them. The tool can't know that they are right or that they are public: that is up to you. If a number is wrong, the certificate is about calls that never happen.

This always writes four certificates, and all four have to pass. It takes the three instructions `andps`, `andnps` and `orps` to be steady, which aren't on Intel's list ([why](../docs/PROOF.md#ml-kem-768-decapsulation)). `verify.py` says so too. The example takes about two minutes and 3 GB of memory. If Node.js runs out, put `--max-old-space-size=6000` right after `node`.

The same works for ML-KEM-1024: say `r9=1568`, and 4, 2, 2, 11 and 5 for the five bytes. For `mlkem::decapsulate`, say `rdx=1088` or `rdx=1568` and `r8=32`, the same five bytes, and `rdi+13959=1`, which says that the key has its secret part. AnTT accepted all eight certificates for ML-KEM-1024 when I made them. They aren't kept here, and unlike those for ML-KEM-768 they come with no example of calls that meet all the conditions.

A number on the stack can't be said, so a function with more than six registers' worth of parameters may be out of reach.

## Reading the answer

The tool works out the least that has to be the same in both calls, by its rules, and everything else may be secret. **It doesn't know which of your parameters are secret.** If a function branches on a length, it says that the length has to be the same, which is fine. If a function branches on a key, it says that of the key, and the theorem is then true but useless. So read the lines that `verify.py` prints:

- **taken to be the same in both calls**: is each of these public? For a pointer, this is about the address, not what is stored there.
- **has to be off that part**: these bytes, counted from where a pointer points, must not be on the function's own part of the stack. That is up to the caller.
- **in memory, has to be public, and off its own part of the stack** and **may not be public, as secrets are stored there**: only certificates for which you said sizes have these, and those for SHA-3 and Ed448, which this tool doesn't write. The first bytes must not depend on a secret, and the second must not overlap anything that you count as public.
- **when it is called, has to hold this number** and **the caller has to see to it that they are**: the sizes that you said.
- **when it is called, the number in the 4 bytes at** ...: only some of those with ranges have this. The caller has to see to it. The theorem says nothing about calls where it doesn't hold.
- **the watch ends**: the theorem says nothing about what happens after these places. `_overflow` is where Rattle's own check of the stack leads when there is no room left.

Parameters come in `rdi`, `rsi`, `rdx`, `rcx`, `r8` and `r9`, and then on the stack. A large result goes where `r11` points.

## When it finds nothing

That doesn't show that the function leaks. The tool says what stood in the way:

- **The timing may depend on what is read from memory**, such as a length in a struct or on the heap. That can be harmless. If it is at a fixed place from where a parameter points and you know the value, [say it](#if-you-know-the-sizes). Otherwise, as for what a pointer in memory leads to, the certificates that this tool writes have no way to say that such a value is public. This is the most common reason, and it rules out most code that uses the heap. The certificates for the steps of SHA-3 can say it, but they came from a version of the tool that isn't here yet.
- **It is too large or takes too long**, if you said sizes. The loops may hang on a number that you didn't say, or run too often to follow each turn.
- **It writes through a pointer that isn't a parameter**, or at an index. The theorem needs to know where writes land. The same goes for a write to an array on the stack at an index.
- **It loses track of the stack pointer**, usually because the function sets it from another register.
- **It calls itself**, directly or through others.
- **It has an instruction or a jump that isn't handled**, such as a jump through a table.
- **It works out a number in a way that a certificate has no words for**, if you said sizes: `not`, `sar`, or adding or subtracting with a carry, on a number that is known.
- **Which instructions it runs depends on how the stack is aligned**, if you said sizes. The four certificates share one list of instructions.

It can also go wrong the other way: the tool finds a certificate and `verify.py` refuses it. The tool has its own copy of the checker's rules, and I compared the two on several thousand small random programs with known sizes. The one difference left that I know of is a load from the stack that spans two values stored apart, which the checker takes to be secret. A refused certificate proves nothing, and says nothing about the function.

Some instructions aren't on Intel's list of steady ones (see [`Steady.antt`](../proof/src/Steady.antt)). If one works on a value, that value has to be the same in both calls.

## How it works

| | |
| --- | --- |
| [`decode.mjs`](decode.mjs) | reads the functions and their instructions from the program |
| [`analyse.mjs`](analyse.mjs) | works out what is the same in both calls at each instruction, going round until nothing changes, and where a difference comes from |
| [`infer.mjs`](infer.mjs) | starts with every parameter secret and gives up only those that it has to, for the function and all that it calls |
| [`certificate.mjs`](certificate.mjs) | writes the answer into [`scripts/frame.antt`](../scripts/frame.antt), the text that all its certificates share |
| [`turns.mjs`](turns.mjs) | the same where the sizes are known: follows the loops turn by turn, and writes into [`scripts/frame-numbers.antt`](../scripts/frame-numbers.antt) |
| [`find.mjs`](find.mjs) | the command |

The two certificates for X25519 in `proof/src` and the eight for `decapsulate` and `encapsulate_ex` are exactly what this tool writes for those functions. The check on GitHub makes those for X25519 and for ML-KEM encapsulation again and compares.

## Which certificates here it can find

It finds the certificates for X25519 by itself, and those for `decapsulate` and `encapsulate_ex` if you [tell it the public sizes](#if-you-know-the-sizes). With the sizes of ML-KEM-1024 it found certificates for that too, which the proof checker accepts. Those for SHA-3, for Ed448, for ML-KEM's whole operations (both sizes) and for X25519MLKEM768 came from versions that aren't ready to share yet, and this one can't find them. For the functions that take a message in, I also had to say by hand what the rule is, for `sha3_256` and `sign` where on the stack the state is, and for X25519MLKEM768 at which places two calls may part. That takes nothing from the proofs, which don't rely on the tool.
