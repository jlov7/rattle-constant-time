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

## Reading the answer

The tool works out the least that has to be the same in both calls, by its rules, and everything else may be secret. **It doesn't know which of your parameters are secret.** If a function branches on a length, it says that the length has to be the same, which is fine. If a function branches on a key, it says that of the key, and the theorem is then true but useless. So read the lines that `verify.py` prints:

- **taken to be the same in both calls**: is each of these public? For a pointer, this is about the address, not what is stored there.
- **has to be off that part**: these bytes, counted from where a pointer points, must not be on the function's own part of the stack. That is up to the caller.
- **in memory, has to be public, and off its own part of the stack** and **may not be public, as secrets are stored there**: only the certificates for SHA-3 have these, which this tool does not write. The first bytes must not depend on a secret, and the second must not overlap anything that you count as public.
- **when it is called, the number in the 4 bytes at** ...: only some of those with ranges have this. The caller has to see to it. The theorem says nothing about calls where it doesn't hold.
- **the watch ends**: the theorem says nothing about what happens after these places. `_overflow` is where Rattle's own check of the stack leads when there is no room left.

Parameters come in `rdi`, `rsi`, `rdx`, `rcx`, `r8` and `r9`, and then on the stack. A large result goes where `r11` points.

## When it finds nothing

That doesn't show that the function leaks. The tool says what stood in the way:

- **The timing may depend on what is read from memory**, such as a length in a struct or on the heap. That can be harmless, but the certificates that this tool writes have no way to say that such a value is public. This is the most common reason, and it rules out most code that uses the heap. The certificates for the steps of SHA-3 can say it, but they came from a newer version of the tool that isn't here yet.
- **It writes through a pointer that isn't a parameter**, or at an index. The theorem needs to know where writes land. The same goes for a write to an array on the stack at an index.
- **It loses track of the stack pointer**, usually because the function sets it from another register.
- **It calls itself**, directly or through others.
- **It has an instruction or a jump that isn't handled**, such as a jump through a table.

Some instructions aren't on Intel's list of steady ones (see [`Steady.antt`](../proof/src/Steady.antt)). If one works on a value, that value has to be the same in both calls.

## How it works

| | |
| --- | --- |
| [`decode.mjs`](decode.mjs) | reads the functions and their instructions from the program |
| [`analyse.mjs`](analyse.mjs) | works out what is the same in both calls at each instruction, going round until nothing changes, and where a difference comes from |
| [`infer.mjs`](infer.mjs) | starts with every parameter secret and gives up only those that it has to, for the function and all that it calls |
| [`certificate.mjs`](certificate.mjs) | writes the answer into [`scripts/frame.antt`](../scripts/frame.antt), the text that all its certificates share |
| [`find.mjs`](find.mjs) | the command |

The two certificates for X25519 in `proof/src` are exactly what this tool writes for those functions. The check on GitHub makes them again and compares.
