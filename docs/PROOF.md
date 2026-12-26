# The proof

For readers who know some formal verification. The [README](../README.md) has the short version.

## The theorem

There are 60 certificates, for eighteen functions: [`X25519.antt`](../proof/src/X25519.antt) for `ecdh`, [`PublicKey.antt`](../proof/src/PublicKey.antt) for `secret_to_public`, four each for Ed448's `public_key` and `sign` and for ML-KEM's `decapsulate`, `alice_decapsulate`, `alice_setup`, `bob_encapsulate` and `encapsulate_ex`, four more each for three of these with the sizes of [ML-KEM-1024](#ml-kem-1024), four each for `server_respond`, `client_finish` and `client_share` of X25519MLKEM768, [`Hash.antt`](../proof/src/Hash.antt) for `sha3_256`, [`Append.antt`](../proof/src/Append.antt) for how SHA-3 takes in a message, and [`AppendLanes.antt`](../proof/src/AppendLanes.antt), [`AppendByte.antt`](../proof/src/AppendByte.antt), [`AppendBytes.antt`](../proof/src/AppendBytes.antt) and [`ExtractLanes.antt`](../proof/src/ExtractLanes.antt) for steps of SHA-3. Each file ends with two theorems about its own certificate. They are the same in the first two and for `public_key`. Those for the steps of SHA-3 have more premises, and [their own section](#ranges-the-steps-of-sha-3), and so have [the whole hash](#a-whole-hash), [Ed448's `sign`](#ed448) and ML-KEM ([decapsulation](#ml-kem-768-decapsulation), [the sender's whole operation](#ml-kem-768-the-senders-whole-operation), [encapsulation](#ml-kem-768-encapsulation)). For [X25519MLKEM768](#x25519mlkem768-where-two-calls-may-part) they say something else, as two calls may part at a few named places. So do those for [the receiver's two operations](#ml-kem-768-the-receivers-two-operations) of ML-KEM. For `client_share` and `alice_setup` there is a third theorem. The last, `on_the_processor`, is about Rattle's detailed model of an x86-64 processor. The one before it, `same_for_all`, is about `exec`, a simpler function by which Rattle's compiler proof describes one instruction.

**`same_for_all`.** Take two states at the start of `ecdh`. In both, these are the same: `rdi`, `rsi`, `rdx` (the three pointers), `r14`, `r15` (which Rattle's runtime uses), the stack pointer, the return address and the permissions of memory. All else may differ, so the secret key and the other side's public key may. For `secret_to_public` there are two pointers, `rdi` and `rsi`, and `rdx` may differ. Then for any number of steps, a watcher sees the same of both runs, and they end in the same way: still going, returned, or at a fault.

What the watcher sees is in [`Watched.antt`](../proof/src/Watched.antt): the address of each instruction, the address and size of each access to memory, and the operands of each instruction that isn't listed as steady.

**`on_the_processor`.** Two runs of the processor from such states go through the same instruction addresses, one after another, for as long as `exec` has a result. This is about one thread that runs alone, with fixed rights to memory, on a processor with the x86-64-v3 features. It is about the addresses of instructions. The accesses to memory that the watcher sees are those of `exec`.

<details>
<summary>Both statements for X25519, as AnTT reads them</summary>

```
pub same_for_all : (base low : ℕ) (Shared : ℕ → Type 0) (s t : State)
    → base + certificate.main.layout.size < 2 ^ 47
    → Placed base low Shared certificate.main.layout s
    → Comparable base low Shared certificate.main.layout lines certificate.main.start certificate.main.parameters
      certificate.main.arguments s t
    → OffStack base low Shared certificate.main.layout s.core.gpr (reached_by reach 0)
    → (steps : ℕ)
    → watched listed lines base steps s ≡ watched listed lines base steps t
```

```
pub on_the_processor : (machine : Host) (image : Image) (readable writable : ℕ → Bool)
    → IsVersion3 machine
    → (base low : ℕ) (Shared : ℕ → Type 0)
    → HasText image base text
    → base + certificate.main.layout.size < 2 ^ 47
    → low + certificate.main.layout.span < 2 ^ 64
    → (certificate.main.layout.aligned ≡ true → low % 64 ≡ 0)
    → ((a : ℕ) → Shared a →
      Elsewhere base low Shared certificate.main.layout a
      × (certificate.main.layout.frozen ≡ true → can_write (permissions image (with_rights readable writable) a) ≡ false))
    → (one other : Cpu Registers)
    → Comparable base low Shared certificate.main.layout lines certificate.main.start certificate.main.parameters certificate.main.arguments
      (state_of machine image readable writable one) (state_of machine image readable writable other)
    → OffStack base low Shared certificate.main.layout (state_of machine image readable writable one).core.gpr (reached_by reach 0)
    → (count : ℕ) {end_one end_other : Cpu Registers}
    → (goes_one : Steps machine image readable writable count one end_one) (goes_other : Steps machine image readable writable count other end_other)
    → let seen = watched listed lines base count (state_of machine image readable writable one) in
      (seen ≡ watched listed lines base count (state_of machine image readable writable other))
      × Begins (addresses seen.events) (went machine image readable writable goes_one)
      × Begins (addresses seen.events) (went machine image readable writable goes_other)
```

</details>

### What it assumes

| Premise | In words |
| --- | --- |
| `Comparable` | the two states agree in what is listed above, and the return address isn't inside these functions |
| `Placed` | the function's part of the stack fits in the address space |
| `base + size < 2 ^ 47` | the program lies where user programs do |
| `OffStack` | the 32 bytes at `rdi` are off the function's part of the stack, which goes from 1,464 bytes (1,432 for `secret_to_public`) below the stack pointer on entry to the end of the return address |
| `HasText`, `IsVersion3` | for the processor only: the bytes are in memory, and the processor has the features |

For SHA-3 all of these are needed too, except that [ranges](#ranges-the-steps-of-sha-3) take the place of `OffStack`.

`aligned` is true only for [Ed448](#ed448) and [ML-KEM](#ml-kem-768-decapsulation), where a function rounds its stack pointer. For the others, the premise about it always holds.

`Shared` stands for addresses that hold public constants. Those for X25519, Ed448 and the whole hash rely on none, so it can be taken as empty. For ML-KEM it has to have six bytes of the key for `decapsulate`, five for `encapsulate_ex`, for `bob_encapsulate` the whole key as it was sent and a table of constants, and for `server_respond` that table and all that the client sent.

`OffStack` is needed. [`Example.antt`](../proof/src/Example.antt) has a small function that stores a secret through a pointer. With the pointer elsewhere, the theorem applies to it for any two secrets (`theorem_applies`). With the pointer to its own stack, two runs look different (`is_needed`).

### Ranges: the steps of SHA-3

`extract_lanes` gets a pointer to the state in `rdi`, a pointer to a buffer in `rsi`, and a number of words in `rcx`. The state is 200 bytes. The eight after it say how far it may be read and how far it has been. The function branches on those, so they have to be public, though they lie next to the secret state. And where it writes depends on how far it has got.

So its certificate also has three lists of ranges, and so do the other four. A range is counted from where a register points on entry, and its length may depend on another register.

| List | What the caller has to see to | For `extract_lanes` |
| --- | --- | --- |
| `told` | these bytes are public: they are in `Shared`, so they are the same in both calls and off the function's part of the stack | the 8 bytes at `rdi + 200` |
| `apart` | none of these bytes is in `Shared`, as secrets are stored there | `rcx` words at `rsi`, and the 200 bytes at `rdi` |
| `reach` | these bytes are off the function's part of the stack | `rcx` words at `rsi`, and the 208 bytes at `rdi` |

No range may go past the end of memory, and registers hold numbers below 2^64. The same in both calls are `rcx`, `rsi`, `rdi`, `r14`, `r15`, the stack pointer, the return address, the permissions of memory and all that is in `Shared`. The function's part of the stack goes from 312 bytes below the stack pointer on entry to the end of the return address, and that takes in what the function it calls uses. All else may differ, so the state may.

[`ExtractLanesExample.antt`](../proof/src/ExtractLanesExample.antt) has calls that meet all of this, for any two states and any number of words below 65,536 (`theorem_applies`). For one state, it shows that the function returns, with and without stirring on the way. It also puts the buffer over the eight public bytes. Then every other premise still holds, and two states look different (`state_shows`).

Two things are left to the caller or not said at all. That the eight bytes don't depend on a secret is for the caller to see to. In SHA-3, they depend on how much has been put in and taken out. And nothing here shows that the reads stay within the state, as nothing in this function compares how far it has been read with 200. What such a read gives is taken to be secret, wherever it is. rattle-sha3's own proofs say that the reads do stay within: less than 200 bytes may be read, and the index stays within those. This theorem doesn't use that.

### A rule about a number in memory: taking a message in

`append_lanes` gets the state in `rdi`, the message in `rsi`, and a number of words in `rcx`. Of the eight bytes after the state, the first four are the rate, which is how many bytes the state takes before it is stirred. The other four say how many it has taken since the last time. The function XORs each word of the message into the state at the place that this number gives, and adds 8 to it. When it is the rate, the function stirs the state and sets the number to 0.

So a store of something secret goes where a number in memory says, and nothing in the code compares that number with 200 or asks that it is below the rate. The certificate therefore has a `rule`, and the theorem a premise, `KeepsTo`. For `append_lanes` it says that, when the function is called:

- the number in the four bytes at `rdi + 204` is below the rate, which is in the four bytes at `rdi + 200`,
- the rate is at most 200,
- and both are multiples of 8.

The ranges are smaller: `told` is the 8 bytes at `rdi + 200`, `apart` the 200 bytes at `rdi`, and `reach` the 208 bytes at `rdi`. Nothing is asked of where the message is, as the function only reads it. The state and the message may differ, except where the message overlaps what is public or the return address. The same registers as for `extract_lanes` are the same in both calls, and the function's part of the stack goes from 296 bytes below the stack pointer on entry.

`append_byte` gets the state in `rdi`, the address of the number in `rsi`, and the byte in `dl`. The number has to be below 200. `told` is its four bytes, `apart` the 200 bytes of the state, and `reach` both. So the two can't overlap. `rdi`, `rsi`, `r14` and `r15` are the same in both calls, and its part of the stack is the return address.

`append_bytes` gets the state in `rdi`, the message in `rsi`, and its length in `rdx`. It XORs byte `i` into the state at the number at `rdi + 204` plus `i`, with a second loop that does four bytes at a time, and at the end it adds the length to the number. So a place is the sum of a number from memory and an index, and the rule speaks of both: when the function is called, the number is below 200, **and with `rdx` added to it, it is at most 200**. `told` is the four bytes of the number, `apart` the 200 bytes of the state, and `reach` the 208 bytes at `rdi`. `rdx`, `rsi`, `rdi`, `r14` and `r15` are the same in both calls, and its part of the stack goes from 8 bytes below the stack pointer on entry to the end of the return address. The state and the message may differ, except where the message overlaps what is public or the return address.

`append` gets the state in `rdi`, the message in `rsi` and its length in `rdx`. The byte at `rdi + 209` says whether the state is being read from. If it isn't 0, the function clears the state and sets the number to 0. Then it takes bytes until the number is a multiple of 8 or none are left, and stirs the state if it is full. After that it takes words through `append_lanes`, and then the bytes that are left. The rule asks less than for `append_lanes`. When the function is called:

- the number at `rdi + 204` is below the rate at `rdi + 200`,
- and the rate is at most 200 and a multiple of 8 (`rounded`).

The number itself doesn't have to be a multiple of 8, and nothing is asked of how the length compares with it. `told` is the 8 bytes at `rdi + 200` and the one at `rdi + 209`, `apart` the 200 bytes of the state, and `reach` the 210 bytes at `rdi`. `rdx`, `rsi`, `rdi`, `r14` and `r15` are the same in both calls, and its part of the stack goes from 360 bytes below the stack pointer on entry to the end of the return address. The state and the message may differ, except where the message overlaps what is public or the return address.

For `extract_lanes` the rule is `none`, and then `KeepsTo` asks for nothing.

From the rule on, the proof follows the number. At each instruction the certificate says that memory holds a number that keeps to the rule plus some constant, and that a register holds it plus a constant, or that divided by 2, 4 or 8. If the raised number isn't the rate, it keeps to the rule again: it was below the rate, both are multiples of 8, and it was raised by 8. Every other store has to go to the function's own stack or to bytes in `apart`, so it can't change the number or the rate.

Where the rule also speaks of a register, the proof follows sums. Where the code adds an index that it has shown to be below what that register held on entry, the certificate says how far the sum is below 200, at least, and a shift right by 3 keeps that. A store of eight bytes at eight times the result then stays within the state, as 200 is a multiple of 8. Once the length is added to the number in memory, nothing more is said of that number. So this theorem doesn't show that another call may follow: the rule has to be shown again.

For `append` two more things are followed. One is whether the number in memory is a multiple of 8. If it is, and it is below the rate, then there is room for a whole word, or for 7 bytes. The other is how many bytes have been taken, and from that how many are left (`long` and `rests` in the certificate, [`Remaining.antt`](../proof/src/Remaining.antt)). After all whole words have been taken, at most 7 are. That is why the last bytes stay within the state. Some instructions are never reached in the state that the certificate gives, such as a loop for tails of 28 bytes or more. The certificate says so with `gone`, and the check has to confirm it. Neither of these adds a premise to the theorem, so `scripts/audit.py` doesn't report them. At the end the function adds what is left to the number in one go. The number was below the rate, and the rate is a multiple of 8. So if what is left is at most 7 and the number is a multiple of 8, or if nothing is left, the sum is below the rate too.

So the rule holds again when `append` returns. [`AppendReturned.antt`](../proof/src/AppendReturned.antt) has two theorems about that:

- `restored`: take two calls that meet every premise above. If the first has returned after some number of steps, the second has returned to the same place after as many. In both memories the number keeps to the rule, the rate is what it was, and every byte that is said to be public is the same in both.
- `same_again`: take two later calls to compare, with the same `rdi` as the earlier one. If the number and the rate are as the earlier call left them, the two look the same, without the rule as a premise. All other premises still have to hold for them.

For a third call and those after it, `keeps-next` in [`Returned.antt`](../proof/src/Returned.antt) gives the rule itself for the later call, so `restored` applies to that one in turn. No single theorem here is about a whole run of calls.

"Returned" means that the run has left the code, and not to `_overflow`, where the function goes if too little stack is left. Nothing is said about the rule there. These two are about `exec`, Rattle's description of the instructions. They aren't carried to the processor's model as `on_the_processor` is. They don't say that a call returns, or that the state then holds the right bytes.

[`AppendLanesExample.antt`](../proof/src/AppendLanesExample.antt) has calls that meet all of this, for a rate of 136, as in SHA3-256, every number below it that is a multiple of 8, any number of words below 2^64, and any two states and messages (`theorem_applies`). For one state and message, it shows that the function returns, with and without stirring on the way. It also starts with a number of 200. Then every other premise still holds, the first word goes over the rate and the number, and two messages look different (`message_shows`). [`AppendByteExample.antt`](../proof/src/AppendByteExample.antt) has the calls for `append_byte`. [`AppendBytesExample.antt`](../proof/src/AppendBytesExample.antt) has them for `append_bytes`, for every number and length that the rule allows, with runs that return through both loops. It also starts with a number of 199 and 19 bytes, where the state is right below the function's part of the stack. Then only the second half of the rule fails, two bytes of the message go over the return address, and two messages look different (`message_shows`). [`AppendExample.antt`](../proof/src/AppendExample.antt) has them for `append`, for every length below 2^64, every rate and number that the rule allows, and any two states and messages. Four runs of it return, and between them they go through each of the steps above. It also breaks each of the three parts of the rule on its own: a number of 200 with a rate of 136, a rate of 196, and a rate of 208 (`message_shows_too_much`, `message_shows_uneven`, `message_shows_too_wide`). Each time every other premise still holds, a word of the message goes over the public bytes, and two messages look different. And it takes two calls in a row (`two_in_a_row`), each of any length below 2^64. Once the first has returned, the second looks the same whatever is secret. When the second starts, the public bytes are as the first left them, and the rest of memory can hold anything, except that the return address is the same fixed one. So are the permissions and all registers but the length. Three runs show with which number `append` returns.

rattle-sha3 [states these rules, or stricter ones,](https://github.com/mikekelly/rattle-sha3/blob/74185faa48d67e42f3b32d1404e2fdb7fa183626/sha3/src/sponge.rt) as contracts of its own, so a caller in Rattle has to show them anyway. There is one exception. While a state is being read from, the project lets the number be equal to the rate. `append` then sets it to 0 before it uses it, but this theorem doesn't cover such a call. For `append_bytes` the project asks that the number and the length together are below the rate. That those are about these bytes of memory isn't proved here. And as before, that the rate and the number don't depend on a secret is for the caller to see to.

<details>
<summary>Both statements for the steps of SHA-3, as AnTT reads them</summary>

```
pub same_for_all : (base low : ℕ) (Shared : ℕ → Type 0) (s t : State)
    → base + certificate.main.layout.size < 2 ^ 47
    → ((r : ℕ) → s.core.gpr r < 2 ^ 64)
    → Placed base low Shared certificate.main.layout s
    → Comparable base low Shared certificate.main.layout lines certificate.main.start certificate.main.parameters
      certificate.main.arguments s t
    → Every (Elsewhere base low Shared certificate.main.layout) s.core.gpr reach
    → Every Shared s.core.gpr told
    → Every (λ a. ¬ Shared a) s.core.gpr apart
    → KeepsTo s.core.gpr s.core.mem rule
    → (steps : ℕ)
    → watched listed lines base steps s ≡ watched listed lines base steps t
```

```
pub on_the_processor : (machine : Host) (image : Image) (readable writable : ℕ → Bool)
    → IsVersion3 machine
    → (base low : ℕ) (Shared : ℕ → Type 0)
    → HasText image base text
    → base + certificate.main.layout.size < 2 ^ 47
    → low + certificate.main.layout.span < 2 ^ 64
    → (certificate.main.layout.aligned ≡ true → low % 64 ≡ 0)
    → ((a : ℕ) → Shared a →
      Elsewhere base low Shared certificate.main.layout a
      × (certificate.main.layout.frozen ≡ true → can_write (permissions image (with_rights readable writable) a) ≡ false))
    → (one other : Cpu Registers)
    → Comparable base low Shared certificate.main.layout lines certificate.main.start certificate.main.parameters certificate.main.arguments
      (state_of machine image readable writable one) (state_of machine image readable writable other)
    → ((r : ℕ) → (state_of machine image readable writable one).core.gpr r < 2 ^ 64)
    → Every (Elsewhere base low Shared certificate.main.layout) (state_of machine image readable writable one).core.gpr reach
    → Every Shared (state_of machine image readable writable one).core.gpr told
    → Every (λ a. ¬ Shared a) (state_of machine image readable writable one).core.gpr apart
    → KeepsTo (state_of machine image readable writable one).core.gpr (state_of machine image readable writable one).core.mem rule
    → (count : ℕ) {end_one end_other : Cpu Registers}
    → (goes_one : Steps machine image readable writable count one end_one) (goes_other : Steps machine image readable writable count other end_other)
    → let seen = watched listed lines base count (state_of machine image readable writable one) in
      (seen ≡ watched listed lines base count (state_of machine image readable writable other))
      × Begins (addresses seen.events) (went machine image readable writable goes_one)
      × Begins (addresses seen.events) (went machine image readable writable goes_other)
```

</details>

### A whole hash

`sha3_256` gets the message in `rdi`, its length in `rsi`, and where the result goes in `rdx`. It makes a state on its own stack: 200 bytes, then the rate, the number that says how many bytes have been taken, and two bytes more. It clears those, sets the rate to 136, calls `append`, pads the message, and calls `extract` for the 32 bytes of the result. Its certificate, [`Hash.antt`](../proof/src/Hash.antt), follows the functions that it calls as if their code stood at the call.

The two calls have the same `rdi`, `rsi`, `rdx`, `r14`, `r15`, stack pointer, return address, permissions of memory and public bytes. The function's part of the stack goes from 824 bytes below the stack pointer on entry to the end of the return address. The only range is the result, the 32 bytes at `rdx` (`reach`). They have to be off that part of the stack, within memory, and **none of them in `Shared`**, as they depend on the message. The message may differ, except where it overlaps something public or the return address. There is no rule and no `KeepsTo`: nothing is asked of any number in memory, or of the length beyond that it fits in a register.

In place of a rule from the caller, the certificate says where the state is (`home_of_state`), and what the number and the rate have to keep to once they are set. Until then nothing is known of them. When the code has set the number to 0 and the rate to 136, AnTT sees that from the values that it stored, and from there on the number is followed as for `append` ([`Inside.antt`](../proof/src/Inside.antt)). For that, and to rule out lines that no run comes to, the certificate also says which registers, stack bytes and flags are known exactly (`exacts`, [`Exact.antt`](../proof/src/Exact.antt)). AnTT has to confirm each of these. They add no premise.

[`HashExample.antt`](../proof/src/HashExample.antt) has calls that meet the premises of `same_for_all`, for every length below 2^64 and any two messages (`theorem_applies`; a message so long that it would go past the end of memory differs only up to there). It also shows five runs that return, for messages of 0, 3, 135, 136 and 137 bytes, so just below, at and just over a block. It doesn't show that the result is the right hash. rattle-sha3's own proofs are about that. Nor is there an example of what goes wrong when the result is public, so I can't say that this premise is needed, only that the proof uses it.

<details>
<summary>Both statements for the whole hash, as AnTT reads them</summary>

```
pub same_for_all : (base low : ℕ) (Shared : ℕ → Type 0) (s t : State)
    → base + certificate.main.layout.size < 2 ^ 47
    → ((r : ℕ) → s.core.gpr r < 2 ^ 64)
    → Placed base low Shared certificate.main.layout s
    → Comparable base low Shared certificate.main.layout lines certificate.main.start certificate.main.parameters
      certificate.main.arguments s t
    → Every (Elsewhere base low Shared certificate.main.layout) s.core.gpr reach
    → Every (λ a. ¬ Shared a) s.core.gpr reach
    → (steps : ℕ)
    → watched listed lines base steps s ≡ watched listed lines base steps t
```

```
pub on_the_processor : (machine : Host) (image : Image) (readable writable : ℕ → Bool)
    → IsVersion3 machine
    → (base low : ℕ) (Shared : ℕ → Type 0)
    → HasText image base text
    → base + certificate.main.layout.size < 2 ^ 47
    → low + certificate.main.layout.span < 2 ^ 64
    → (certificate.main.layout.aligned ≡ true → low % 64 ≡ 0)
    → ((a : ℕ) → Shared a →
      Elsewhere base low Shared certificate.main.layout a
      × (certificate.main.layout.frozen ≡ true → can_write (permissions image (with_rights readable writable) a) ≡ false))
    → (one other : Cpu Registers)
    → Comparable base low Shared certificate.main.layout lines certificate.main.start certificate.main.parameters certificate.main.arguments
      (state_of machine image readable writable one) (state_of machine image readable writable other)
    → ((r : ℕ) → (state_of machine image readable writable one).core.gpr r < 2 ^ 64)
    → Every (Elsewhere base low Shared certificate.main.layout) (state_of machine image readable writable one).core.gpr reach
    → Every (λ a. ¬ Shared a) (state_of machine image readable writable one).core.gpr reach
    → (count : ℕ) {end_one end_other : Cpu Registers}
    → (goes_one : Steps machine image readable writable count one end_one) (goes_other : Steps machine image readable writable count other end_other)
    → let seen = watched listed lines base count (state_of machine image readable writable one) in
      (seen ≡ watched listed lines base count (state_of machine image readable writable other))
      × Begins (addresses seen.events) (went machine image readable writable goes_one)
      × Begins (addresses seen.events) (went machine image readable writable goes_other)
```

</details>

### Ed448

`public_key` gets the secret key in `rdi` and where the public key goes in `rsi`. `sign` gets the secret key in `rdi`, the message in `rsi` and its length in `rdx`, the context in `rcx` and its length in `r8`, and where the signature goes in `r9`. In the two calls that are compared, these are the same, as are `r14`, `r15`, the stack pointer, the return address, the permissions of memory and the public bytes. The key, the message and the context may differ, except where they overlap something public or the return address.

**Four certificates each.** `scalar_mul` rounds its stack pointer down to a multiple of 64. Where it and the functions that it calls keep things then depends on what the stack pointer leaves on entry when it is divided by 64. By the calling convention it leaves 8 when it is divided by 16, so that is 8, 24, 40 or 56, and the files are named after it. In these, `aligned` is true, and the premise about it says which of the four the call is. `every_side` in [`Ed448KeyExample.antt`](../proof/src/Ed448KeyExample.antt) and [`Ed448SignExample.antt`](../proof/src/Ed448SignExample.antt) shows that one of them fits each stack pointer that keeps to the convention, if the stack pointer on entry is at least 4,704 for `public_key`, or 6,112 for `sign`. The four go down 4,648 to 4,696 bytes and 6,056 to 6,104 bytes.

**`public_key`** has the theorems of X25519, with the 57 bytes at `rsi` for the result. It hashes a fixed number of bytes, so every place in the hash's state is a fixed one, which the checker works out.

**`sign`** hashes a message of any length, so that isn't enough. The key is hashed first, then twice the message, each time with other bytes in front. The certificate follows all the code that hashes as if it stood at the call, as for the whole hash, and says at each node which length is being followed (`lengths`). The functions for the curve and the scalars have a part each, as for X25519. [`Across.antt`](../proof/src/Across.antt) proves that the two go together. What is known of the state still holds when a function with a part of its own returns, if it is only about places on the stack that the caller counts on.

The 114 bytes of the signature have to be off the function's own part of the stack (`OffStack`, `Elsewhere`), within memory, and not in `Shared`. `frozen` is true for both functions, as for X25519: what is in `Shared` can't be written. No constants are relied on, so `Shared` can be taken as empty.

A context of more than 255 bytes makes `sign` write zeros and answer `false`. That depends on the length alone.

The two example files have calls that meet all premises of `same_for_all`, for any two keys, and for `sign` any two messages and contexts, of any lengths below 2^64, in each of the four ways (`theorem_applies`). AnTT refuses a file if anything in a file that it imports is wrong, so checking these two also checks all eight certificates. `scripts/verify.py` also asks for each of the eight whether it rests on an axiom. They show for one call each that it goes on for 200,000 instructions without a fault, and is in the functions for the curve by then (`gets_far`). That these calls return isn't shown. The one call that is followed to its end is that of `sign` with a context of 256 bytes, after 11 instructions (`too_long`).

<details>
<summary>Both statements for <code>sign</code>, as AnTT reads them</summary>

```
pub same_for_all : (base low : ℕ) (Shared : ℕ → Type 0) (s t : State)
    → base + certificate.main.layout.size < 2 ^ 47
    → ((r : ℕ) → s.core.gpr r < 2 ^ 64)
    → Placed base low Shared certificate.main.layout s
    → Comparable base low Shared certificate.main.layout lines certificate.main.start certificate.main.parameters
      certificate.main.arguments s t
    → OffStack base low Shared certificate.main.layout s.core.gpr (reached_by reach 0)
    → Every (Elsewhere base low Shared certificate.main.layout) s.core.gpr signature
    → Every (λ a. ¬ Shared a) s.core.gpr signature
    → (steps : ℕ)
    → watched listed lines base steps s ≡ watched listed lines base steps t
```

```
pub on_the_processor : (machine : Host) (image : Image) (readable writable : ℕ → Bool)
    → IsVersion3 machine
    → (base low : ℕ) (Shared : ℕ → Type 0)
    → HasText image base text
    → base + certificate.main.layout.size < 2 ^ 47
    → low + certificate.main.layout.span < 2 ^ 64
    → (certificate.main.layout.aligned ≡ true → low % 64 ≡ 0)
    → ((a : ℕ) → Shared a →
      Elsewhere base low Shared certificate.main.layout a
      × (certificate.main.layout.frozen ≡ true → can_write (permissions image (with_rights readable writable) a) ≡ false))
    → (one other : Cpu Registers)
    → Comparable base low Shared certificate.main.layout lines certificate.main.start certificate.main.parameters certificate.main.arguments
      (state_of machine image readable writable one) (state_of machine image readable writable other)
    → ((r : ℕ) → (state_of machine image readable writable one).core.gpr r < 2 ^ 64)
    → OffStack base low Shared certificate.main.layout (state_of machine image readable writable one).core.gpr (reached_by reach 0)
    → Every (Elsewhere base low Shared certificate.main.layout) (state_of machine image readable writable one).core.gpr signature
    → Every (λ a. ¬ Shared a) (state_of machine image readable writable one).core.gpr signature
    → (count : ℕ) {end_one end_other : Cpu Registers}
    → (goes_one : Steps machine image readable writable count one end_one) (goes_other : Steps machine image readable writable count other end_other)
    → let seen = watched listed lines base count (state_of machine image readable writable one) in
      (seen ≡ watched listed lines base count (state_of machine image readable writable other))
      × Begins (addresses seen.events) (went machine image readable writable goes_one)
      × Begins (addresses seen.events) (went machine image readable writable goes_other)
```

</details>

### ML-KEM-768 decapsulation

This is the library's internal `decapsulate`, not the public `decapsulate_768`, which reads the key in from its bytes first. It gets the key in `rdi`, the ciphertext in `rsi` and its length in `rdx`, and where the shared secret goes in `rcx`, with its length in `r8`. In the two calls that are compared, the three pointers are the same, the lengths are 1,088 and 32, and `r14`, `r15`, the stack pointer, the return address, the permissions of memory and the public bytes are the same. The keys and the ciphertexts may differ in all but the six bytes below, except where they overlap something public or the return address. So it doesn't matter either whether a ciphertext was made for its key.

**Six bytes of the key are given** (`given`, and `Are-given` in the statement). The key is a structure in memory that says which size of ML-KEM it is for. Bytes 1 to 5 from `rdi` have to be 3, 2, 2, 10 and 4, which is ML-KEM-768, and byte 13,959 has to be 1, which says that the private part is there. They have to be public (`told`), so they are the same in both calls. Loops and lengths hang on them. [`GivenBytes.antt`](../proof/src/GivenBytes.antt) and [`Unwritten.antt`](../proof/src/Unwritten.antt) prove that a load of them gives these numbers all through the run, as no store of the function goes to anything public. So `frozen` is false: the key may be in memory that can be written. [`Numbered.antt`](../proof/src/Numbered.antt) has the theorem.

The 32 bytes of the shared secret (`reach`, `apart`) have to be off the function's own part of the stack, within memory, and not in `Shared`.

**The policy is looser than for the others.** It is `bitwise` ([`Bitwise.antt`](../proof/src/Bitwise.antt)): `listed`, and `andps`, `andnps` and `orps`. The compiler uses the first and the last of these here (as `vandps` and `vorps`) for bits of whole numbers, also on secrets. Intel's list has `pand`, `pandn` and `por`, which compute the same bits, but not these three. AnTT refuses the certificate under `listed`. With [a changed compiler](#without-andps-andnps-and-orps) the same policy allows only what is on the list.

**The nodes are computed.** Every loop but the one in Keccak is followed turn by turn, which makes about 290,000 nodes. The certificate has 239 places where the ways of the code part or meet (`stages`), and AnTT works out the rest from them ([`Unroll.antt`](../proof/src/Unroll.antt)). Nothing rests on how: `check` goes over what comes out as if it had been written down.

**Four certificates**, as for Ed448, since `decapsulate` rounds its own stack pointer down to a multiple of 64. `every_side` in [`MlKemExample.antt`](../proof/src/MlKemExample.antt) shows that one of them fits each stack pointer that keeps to the convention and is at least 20,552. They go down 20,504 to 20,552 bytes.

The example file also has calls that meet all premises of `same_for_all`, for any two keys and any two ciphertexts, with fixed pointers, registers and permissions, in each of the four ways (`theorem_applies`). It follows one call to its end: it returns after 343,581 instructions and says that there was no error (`whole_run`). The key and the ciphertext there are made up and don't belong together, so this is most likely the way in which the ciphertext is rejected. A call with a ciphertext that was made for its key isn't followed. And it shows that a call with a key that says it has no private part leaves within 200 instructions and looks different (`is_needed`).

<details>
<summary>Both statements for <code>decapsulate</code>, as AnTT reads them</summary>

```
pub same_for_all : (base low : ℕ) (Shared : ℕ → Type 0) (s t : State)
    → base + certificate.main.layout.size < 2 ^ 47
    → Placed base low Shared certificate.main.layout s
    → Comparable base low Shared certificate.main.layout lines certificate.main.start certificate.main.parameters
      certificate.main.arguments s t
    → OffStack base low Shared certificate.main.layout s.core.gpr (reached_by reach 0)
    → Open Shared s.core.gpr (reached_by told 0)
    → Beside Shared s.core.gpr (reached_by apart 0)
    → ((r : ℕ) → s.core.gpr r < 2 ^ 64)
    → Are-given s.core.gpr given s.core.mem
    → (steps : ℕ)
    → watched bitwise lines base steps s ≡ watched bitwise lines base steps t
```

```
pub on_the_processor : (machine : Host) (image : Image) (readable writable : ℕ → Bool)
    → IsVersion3 machine
    → (base low : ℕ) (Shared : ℕ → Type 0)
    → HasText image base text
    → base + certificate.main.layout.size < 2 ^ 47
    → low + certificate.main.layout.span < 2 ^ 64
    → (certificate.main.layout.aligned ≡ true → low % 64 ≡ 0)
    → ((a : ℕ) → Shared a →
      Elsewhere base low Shared certificate.main.layout a
      × (certificate.main.layout.frozen ≡ true → can_write (permissions image (with_rights readable writable) a) ≡ false))
    → (one other : Cpu Registers)
    → Comparable base low Shared certificate.main.layout lines certificate.main.start certificate.main.parameters certificate.main.arguments
      (state_of machine image readable writable one) (state_of machine image readable writable other)
    → OffStack base low Shared certificate.main.layout (state_of machine image readable writable one).core.gpr (reached_by reach 0)
    → Open Shared (state_of machine image readable writable one).core.gpr (reached_by told 0)
    → Beside Shared (state_of machine image readable writable one).core.gpr (reached_by apart 0)
    → ((r : ℕ) → (state_of machine image readable writable one).core.gpr r < 2 ^ 64)
    → Are-given (state_of machine image readable writable one).core.gpr given (state_of machine image readable writable one).core.mem
    → (count : ℕ) {end_one end_other : Cpu Registers}
    → (goes_one : Steps machine image readable writable count one end_one) (goes_other : Steps machine image readable writable count other end_other)
    → let seen = watched bitwise lines base count (state_of machine image readable writable one) in
      (seen ≡ watched bitwise lines base count (state_of machine image readable writable other))
      × Begins (addresses seen.events) (went machine image readable writable goes_one)
      × Begins (addresses seen.events) (went machine image readable writable goes_other)
```

</details>

### ML-KEM-768, the sender's whole operation

This is `mlkem::workflow::bob_encapsulate`, which the public `encapsulate_768` calls with the sizes filled in, and does nothing else (I read that in the source; the compiled library here has no `encapsulate_768` of its own). It gets the number of the parameter set in `rdi`, where the 32 random bytes are in `rcx`, the key as it was sent in `rsi` with its length in `rdx`, where the shared secret goes in `r8`, and where the ciphertext goes in `r9`. The size of that place, 1,088, is passed on the stack. In both calls `rdi` is 0, which stands for ML-KEM-768, `rdx` is 1,184, and the four pointers and the size on the stack are the same. The random bytes may differ, except where they overlap something public, that size or the return address.

**The key is public** (`told`): all 1,184 bytes are the same in both calls, and nothing is asked of what they are. So calls with a key that the function turns away are covered too.

Three premises are new. A caller sees to the first, whoever loads the program to the second, and the third holds of any real memory.

| Premise | In words |
| --- | --- |
| `Bytes-are low begins` | the eight bytes above the return address hold 1,088, the room for the ciphertext |
| `Tabled base Shared table` | bytes 8,448 to 8,639 of the program are public (in `Shared`). So they are the same in both calls, and neither the function's own part of the stack nor the two results lie over them. In this library they are Keccak's round constants, in a segment that is loaded as read-only, but the premise doesn't say that |
| `Small` | each address in memory holds a number below 256. A real memory can't do otherwise, but Rattle's models have any number there |

`Are-given`, from `decapsulate`, is in the statement too but asks nothing here, since nothing has to be known of the key.

`reach` and `apart` are the 32 bytes of the shared secret and the 1,088 of the ciphertext, as for `encapsulate_ex` below, and the policy is `bitwise` too.

**What the checker follows here and not for the others** ([`Carried.antt`](../proof/src/Carried.antt)). The function reads the key into a structure on its stack and copies that, 32 bytes at a time, with the numbers in it that later loops go by. So at each instruction it is also known which bytes of the stack and of the vector registers hold a certain number ([`Copied.antt`](../proof/src/Copied.antt)). And the part that works a matrix out of the key throws away numbers that are too large, so how many it has so far is only known to be below 256. For its two stores at that index, AnTT computes from the comparisons in the code that they stay in a stretch of the function's own stack ([`Within.antt`](../proof/src/Within.antt)). The loop that reads Keccak's constants is handled in the same way.

The nodes are 249,875 for each of the four certificates, worked out from 2,231 places. They go down 42,216 to 42,264 bytes.

In [`MlKemSendExample.antt`](../proof/src/MlKemSendExample.antt), `every_side` shows that one of the four certificates fits each stack pointer that keeps to the convention and is at least 42,264. `theorem_applies` has calls that meet all premises for any key and any random bytes, with fixed pointers, registers and permissions, in each of the four ways. `is_rejected` follows one call to its end, with a key whose numbers are too large. It is turned away after 3,802 instructions, with the answer 0. `is_needed` shows that this call looks different from one with a key that is all zeros, so the key does have to be the same. No call with a key that is taken is followed to its end here. That is hundreds of thousands of instructions, for which AnTT needs more memory than the 8 GB that it allows itself by default. For `encapsulate_ex`, the step that makes the ciphertext, there is [such a run](#ml-kem-768-encapsulation).

<details>
<summary>Both statements for <code>bob_encapsulate</code>, as AnTT reads them</summary>

```
pub same_for_all : (base low : ℕ) (Shared : ℕ → Type 0) (s t : State)
    → base + certificate.main.layout.size < 2 ^ 47
    → Placed base low Shared certificate.main.layout s
    → Comparable base low Shared certificate.main.layout lines certificate.main.start certificate.main.parameters
      certificate.main.arguments s t
    → OffStack base low Shared certificate.main.layout s.core.gpr (reached_by reach 0)
    → Open Shared s.core.gpr (reached_by told 0)
    → Beside Shared s.core.gpr (reached_by apart 0)
    → ((r : ℕ) → s.core.gpr r < 2 ^ 64)
    → Are-given s.core.gpr given s.core.mem
    → Small s.core.mem
    → Bytes-are low begins s.core.mem
    → Tabled base Shared table
    → (steps : ℕ)
    → watched bitwise lines base steps s ≡ watched bitwise lines base steps t
```

```
pub on_the_processor : (machine : Host) (image : Image) (readable writable : ℕ → Bool)
    → IsVersion3 machine
    → (base low : ℕ) (Shared : ℕ → Type 0)
    → HasText image base text
    → base + certificate.main.layout.size < 2 ^ 47
    → low + certificate.main.layout.span < 2 ^ 64
    → (certificate.main.layout.aligned ≡ true → low % 64 ≡ 0)
    → ((a : ℕ) → Shared a →
      Elsewhere base low Shared certificate.main.layout a
      × (certificate.main.layout.frozen ≡ true → can_write (permissions image (with_rights readable writable) a) ≡ false))
    → (one other : Cpu Registers)
    → Comparable base low Shared certificate.main.layout lines certificate.main.start certificate.main.parameters certificate.main.arguments
      (state_of machine image readable writable one) (state_of machine image readable writable other)
    → OffStack base low Shared certificate.main.layout (state_of machine image readable writable one).core.gpr (reached_by reach 0)
    → Open Shared (state_of machine image readable writable one).core.gpr (reached_by told 0)
    → Beside Shared (state_of machine image readable writable one).core.gpr (reached_by apart 0)
    → ((r : ℕ) → (state_of machine image readable writable one).core.gpr r < 2 ^ 64)
    → Are-given (state_of machine image readable writable one).core.gpr given (state_of machine image readable writable one).core.mem
    → Small (state_of machine image readable writable one).core.mem
    → Bytes-are low begins (state_of machine image readable writable one).core.mem
    → Tabled base Shared table
    → (count : ℕ) {end_one end_other : Cpu Registers}
    → (goes_one : Steps machine image readable writable count one end_one) (goes_other : Steps machine image readable writable count other end_other)
    → let seen = watched bitwise lines base count (state_of machine image readable writable one) in
      (seen ≡ watched bitwise lines base count (state_of machine image readable writable other))
      × Begins (addresses seen.events) (went machine image readable writable goes_one)
      × Begins (addresses seen.events) (went machine image readable writable goes_other)
```

</details>

### X25519MLKEM768, where two calls may part

`server_respond` and `client_finish` have branches on something that comes from a secret, and tell their caller of it. (The third, `client_share`, has [a load](#the-clients-key-pair) in place of a branch, and one theorem more.) So the statement is another one, `same_or_parted`. For any number of steps, one of two things holds:

- the two calls look the same, or
- there is an earlier step, `p.at_step`, at which both are at the same one of a few named branches and go different ways (`Part-ways`, in [`Parting.antt`](../proof/src/Parting.antt)), and up to there they look the same.

Which of the two it is can be worked out from the two states, so it is a result and not a premise. After such a parting nothing is said. By the letter of `Part-ways`, two calls would also part there if one of them faulted at the branch and the other didn't. The theorem doesn't tell the two apart.

**Those branches are a part of the certificate** (`partings`), so they are a part of the statement, and `scripts/audit.py` says where they are. The checker lets no other branch go by something secret, nor one of these if it isn't marked (`all_carried_along` in [`Carried.antt`](../proof/src/Carried.antt)). The theorem names a place in the program. It doesn't say who called the code there, and nothing about how much a parting shows. What a branch asks is my reading of the code and of the source, not part of the proof.

The premises are those for [the sender](#ml-kem-768-the-senders-whole-operation), with these differences. No register has to hold a certain number, and there is no parameter on the stack, so nothing has to be left there (`begins` is empty). And every cell of memory holds a byte in both calls, which is so of any real memory. The policy is `bitwise` too.

<details>
<summary>Both statements, as AnTT reads them</summary>

```
pub same_or_parted : (base low : ℕ) (Shared : ℕ → Type 0) (s t : State)
    → base + certificate.main.layout.size < 2 ^ 47
    → Placed base low Shared certificate.main.layout s
    → Comparable base low Shared certificate.main.layout lines certificate.main.start certificate.main.parameters
      certificate.main.arguments s t
    → OffStack base low Shared certificate.main.layout s.core.gpr (reached_by reach 0)
    → Open Shared s.core.gpr (reached_by told 0)
    → Beside Shared s.core.gpr (reached_by apart 0)
    → ((r : ℕ) → s.core.gpr r < 2 ^ 64)
    → Are-given s.core.gpr given s.core.mem
    → Small s.core.mem
    → Small t.core.mem
    → Bytes-are low begins s.core.mem
    → Tabled base Shared table
    → (steps : ℕ)
    → (watched bitwise lines base steps s ≡ watched bitwise lines base steps t)
      ⊎ ((p : Part-ways lines base partings steps s t) × (watched bitwise lines base p.at_step s ≡ watched bitwise lines base p.at_step t))
```

```
pub on_the_processor : (machine : Host) (image : Image) (readable writable : ℕ → Bool)
    → IsVersion3 machine
    → (base low : ℕ) (Shared : ℕ → Type 0)
    → HasText image base text
    → base + certificate.main.layout.size < 2 ^ 47
    → low + certificate.main.layout.span < 2 ^ 64
    → (certificate.main.layout.aligned ≡ true → low % 64 ≡ 0)
    → ((a : ℕ) → Shared a →
      Elsewhere base low Shared certificate.main.layout a
      × (certificate.main.layout.frozen ≡ true → can_write (permissions image (with_rights readable writable) a) ≡ false))
    → (one other : Cpu Registers)
    → Comparable base low Shared certificate.main.layout lines certificate.main.start certificate.main.parameters certificate.main.arguments
      (state_of machine image readable writable one) (state_of machine image readable writable other)
    → OffStack base low Shared certificate.main.layout (state_of machine image readable writable one).core.gpr (reached_by reach 0)
    → Open Shared (state_of machine image readable writable one).core.gpr (reached_by told 0)
    → Beside Shared (state_of machine image readable writable one).core.gpr (reached_by apart 0)
    → ((r : ℕ) → (state_of machine image readable writable one).core.gpr r < 2 ^ 64)
    → Are-given (state_of machine image readable writable one).core.gpr given (state_of machine image readable writable one).core.mem
    → Small (state_of machine image readable writable one).core.mem
    → Small (state_of machine image readable writable other).core.mem
    → Bytes-are low begins (state_of machine image readable writable one).core.mem
    → Tabled base Shared table
    → (count : ℕ) {end_one end_other : Cpu Registers}
    → (goes_one : Steps machine image readable writable count one end_one) (goes_other : Steps machine image readable writable count other end_other)
    → let seen = λ (n : ℕ). watched bitwise lines base n (state_of machine image readable writable one) in
      ((seen count ≡ watched bitwise lines base count (state_of machine image readable writable other))
        × Begins (addresses (seen count).events) (went machine image readable writable goes_one)
        × Begins (addresses (seen count).events) (went machine image readable writable goes_other))
      ⊎ ((p : Part-ways lines base partings count (state_of machine image readable writable one) (state_of machine image readable writable other))
        × (seen p.at_step ≡ watched bitwise lines base p.at_step (state_of machine image readable writable other))
        × Begins (addresses (seen p.at_step).events) (went machine image readable writable goes_one)
        × Begins (addresses (seen p.at_step).events) (went machine image readable writable goes_other))
```

</details>

#### The server's whole half

This is `x25519mlkem768::server_respond`. It gets the 1,216 bytes that the client sent in `rdi`, 32 random bytes for ML-KEM in `rsi`, the server's X25519 secret in `rdx`, where the server's 1,120 bytes go in `rcx`, and where the 64 bytes of the shared secret go in `r8`. In both calls those five pointers are the same, and so is all that the client sent (`told`), whatever it is. The random bytes and the secret may differ, except where they overlap something public or the return address. `reach` and `apart` are the two results.

**One branch is named**, 169 bytes into `combine::server_respond`. After the first X25519 the code asks whether the result is all zeros, as TLS 1.3 wants. If so, it wipes the results and answers `ZeroX25519Secret`. Only the call whose result isn't zero can go on to a second X25519, for the server's own public key. The library's own proofs say that the function answers `ZeroX25519Secret` exactly when that result is all zeros. I haven't run them again.

**Two such calls should never part, but that isn't proved here.** By its source, this X25519 takes each secret to be 8m for a number m of at least 2^251 and below 2^252. The curve has 8 times a prime number of points and its twist 4 times another, and both primes are above 2^252. So multiplying by m doesn't make zero of a point that 8 didn't, and whether the result is all zeros depends on what the client sent alone. This is an argument on paper, and it takes for granted that the compiled code computes X25519. The theorem doesn't use it.

One more kind of store is followed here ([`Outward.antt`](../proof/src/Outward.antt)): through a pointer that was passed, at an index of which only a limit is known. The code clears and fills the server's 1,120 bytes in this way.

The nodes are 297,630 for each of the first and third certificates and 297,623 for the others, worked out from 2,705 places. They go down 44,600 to 44,648 bytes.

In [`ServerExample.antt`](../proof/src/ServerExample.antt), `every_side` shows that one of the four certificates fits each stack pointer that keeps to the convention and is at least 44,648. `theorem_applies` has calls that meet all premises for anything that the client sent and any secrets, with fixed pointers, registers and permissions, in each of the four ways. `gets_far` follows one call for 200,000 instructions without a fault. That is still in the part with ML-KEM, and going on needs more memory than AnTT allows itself. So it isn't shown here that a call gets to X25519, to that branch or to its end without a fault.

#### The client's last step

This is `x25519mlkem768::client_finish`. It gets the client's private key in `rdi`, the 1,120 bytes that the server sent in `rsi`, and where the 64 bytes of the shared secret go in `rdx`. The key is 2,432 bytes: ML-KEM's private key and then the X25519 secret. Bytes 1,152 to 2,367 of it are the ML-KEM public key, which the client has sent, and its hash. Those are public (`told`). In both calls the three pointers and those 1,216 bytes are the same. The rest of the key may differ, and so may all that the server sent, except where they overlap something public or the return address. `reach` and `apart` are the 64 bytes of the result.

**Two branches are named.** Both can part two calls, and [`ClientExample.antt`](../proof/src/ClientExample.antt) has a pair for each. In the pair for the second, both keys have numbers that are too large, so no example shows it with a well-made key:

- 332 bytes into `mlkem::ntt::vector_decode_and_decompress`, on whether a number in the secret part of the ML-KEM key is too large. The function then answers `InvalidDecapsulationKey`. Key generation never makes such a key. The same instruction is also run when the public vector is read. That is the same in both calls, so I expect no parting then, but the theorem doesn't rule it out.
- 694 bytes into `client_finish`, on whether what X25519 gives is all zeros. The function then answers `ZeroX25519Secret`. Unlike for the server, what the other side sent may differ here, and it can be something for which the result is zero.

**Single bytes are followed here** ([`SameBytes.antt`](../proof/src/SameBytes.antt), [`Bytewise.antt`](../proof/src/Bytewise.antt)). The function copies its key 32 bytes at a time, and one of those copies can have bytes of the secret vector and of the public key in it. The checker says of a vector register that it is the same in both calls, or that it may differ, so it would lose the public ones. The certificate can also say of single bytes, on the stack and in vector registers, that they are the same (`singles`), and that a load reads nothing but such bytes and public ones (`loads`). AnTT checks both. Two of the four certificates need it, for one load each.

The nodes are 413,425 for each of the first and third certificates and 413,439 for the others, worked out from 3,393 and 3,389 places. They go down 52,200 to 52,248 bytes.

In `ClientExample.antt`, `every_side` shows that one of the four certificates fits each stack pointer that keeps to the convention and is at least 52,248. `theorem_applies` has calls that meet all premises for any public part, any secrets and anything from the server, with fixed pointers, registers and permissions, in each of the four ways. `zeros_return` and `too_large_returns` follow two calls to their return, after 865,038 and 529,819 instructions. By my reading both end in one of the two errors, so no call that succeeds has been followed.

#### The client's key pair

This is `x25519mlkem768::client_share`. It gets 64 random bytes for ML-KEM in `rdi` and the 32 of the X25519 secret in `rsi`, where the 1,216 bytes that the client sends go in `rdx`, and where the 2,432 of its private key go in `rcx`. In both calls those four pointers are the same. All 96 secret bytes may differ. Nothing in memory is said to be public but Keccak's constants, so `told` is empty. `reach` and `apart` are the two results.

**One load is named, and not a branch.** ML-KEM hashes the first 32 random bytes, with one fixed byte behind them, to 64 bytes. The first half is the public seed, which the client sends at the end of its ML-KEM key. The matrix is made from it by throwing away numbers that are too large, so how long that takes depends on it. The second half has to stay secret, as the private key is made from it. `parting` is where the 32 bytes of the first half are first read. Two calls part there if what they read differs.

**`same_or_parted` says little here.** Both halves come out of one hash, so two calls with the same public seed will hardly ever have other secret halves. The statement would still hold if the secret half showed after that load. So the certificates for this function have a third theorem, `only_the_exception`:

1. Take any two calls that can be compared, and stop the first where it is at `parting`. Then the second is there after as many steps, and up to there the two looked the same.
2. Now let that load read the same in the second as in the first. Let all else be as the second call has made it, or change that as well, in any way that keeps `at_parting`, what is public, and the permissions of memory (`Same-but`, in [`Swapped.antt`](../proof/src/Swapped.antt)). From there on the two look the same, for any number of steps.

`at_parting` lists what is the same in any two calls that are there. That it is so is a part of the proof, so to keep it hides nothing. AnTT checks that no run comes to that load twice (`once`). In [`ClientKeysExample.antt`](../proof/src/ClientKeysExample.antt), `only_the_seed` says it for this function: what is seen of the secrets, from start to end, is what those 32 bytes show. `any_other_half` is the case that matters most: the second call gets the public seed of the first, and any 32 bytes at all as its secret half.

What it doesn't say:

- It is about `exec` only. `on_the_processor` is there for `same_or_parted`, not for this one.
- It doesn't say that such a state can come about. Most of them can't, as the secret half goes with the public one. What is seen would be the same even then.
- That those 32 bytes are the public seed is my reading of the code. What is proved is which instruction reads them and where they lie. In the one call that is followed to its return, they are bytes 1,152 to 1,183 of what is sent, where the ML-KEM key ends.
- It doesn't say that the public seed tells nothing of the secrets. That is a matter of the hash.

The nodes are 213,485 or 213,506 for each of the four certificates, worked out from 1,681 places. They go down 46,008 to 46,056 bytes.

In `ClientKeysExample.antt`, `every_side` shows that one of the four certificates fits each stack pointer that keeps to the convention and is at least 46,056. `theorem_applies` and `seed_applies` have calls that meet all premises for any secrets, with fixed pointers, registers and permissions, in each of the four ways. With zeros in every secret byte and with ones, both calls are at the load after 10,732 instructions, both halves of their hashes differ, and after 35,095 the two are at different instructions. So the exception is needed. `zeros_return` follows the first of them to its return after 974,049.

<details>
<summary>All three statements, as AnTT reads them</summary>

The first two read as those above, without the premise that the memory of the second call holds bytes, which only single bytes need.

```
pub same_or_parted : (base low : ℕ) (Shared : ℕ → Type 0) (s t : State)
    → base + certificate.main.layout.size < 2 ^ 47
    → Placed base low Shared certificate.main.layout s
    → Comparable base low Shared certificate.main.layout lines certificate.main.start certificate.main.parameters
      certificate.main.arguments s t
    → OffStack base low Shared certificate.main.layout s.core.gpr (reached_by reach 0)
    → Open Shared s.core.gpr (reached_by told 0)
    → Beside Shared s.core.gpr (reached_by apart 0)
    → ((r : ℕ) → s.core.gpr r < 2 ^ 64)
    → Are-given s.core.gpr given s.core.mem
    → Small s.core.mem
    → Bytes-are low begins s.core.mem
    → Tabled base Shared table
    → (steps : ℕ)
    → (watched bitwise lines base steps s ≡ watched bitwise lines base steps t)
      ⊎ ((p : Part-ways lines base the_place steps s t) × (watched bitwise lines base p.at_step s ≡ watched bitwise lines base p.at_step t))
```

```
pub on_the_processor : (machine : Host) (image : Image) (readable writable : ℕ → Bool)
    → IsVersion3 machine
    → (base low : ℕ) (Shared : ℕ → Type 0)
    → HasText image base text
    → base + certificate.main.layout.size < 2 ^ 47
    → low + certificate.main.layout.span < 2 ^ 64
    → (certificate.main.layout.aligned ≡ true → low % 64 ≡ 0)
    → ((a : ℕ) → Shared a →
      Elsewhere base low Shared certificate.main.layout a
      × (certificate.main.layout.frozen ≡ true → can_write (permissions image (with_rights readable writable) a) ≡ false))
    → (one other : Cpu Registers)
    → Comparable base low Shared certificate.main.layout lines certificate.main.start certificate.main.parameters certificate.main.arguments
      (state_of machine image readable writable one) (state_of machine image readable writable other)
    → OffStack base low Shared certificate.main.layout (state_of machine image readable writable one).core.gpr (reached_by reach 0)
    → Open Shared (state_of machine image readable writable one).core.gpr (reached_by told 0)
    → Beside Shared (state_of machine image readable writable one).core.gpr (reached_by apart 0)
    → ((r : ℕ) → (state_of machine image readable writable one).core.gpr r < 2 ^ 64)
    → Are-given (state_of machine image readable writable one).core.gpr given (state_of machine image readable writable one).core.mem
    → Small (state_of machine image readable writable one).core.mem
    → Bytes-are low begins (state_of machine image readable writable one).core.mem
    → Tabled base Shared table
    → (count : ℕ) {end_one end_other : Cpu Registers}
    → (goes_one : Steps machine image readable writable count one end_one) (goes_other : Steps machine image readable writable count other end_other)
    → let seen = λ (n : ℕ). watched bitwise lines base n (state_of machine image readable writable one) in
      ((seen count ≡ watched bitwise lines base count (state_of machine image readable writable other))
        × Begins (addresses (seen count).events) (went machine image readable writable goes_one)
        × Begins (addresses (seen count).events) (went machine image readable writable goes_other))
      ⊎ ((p : Part-ways lines base the_place count (state_of machine image readable writable one) (state_of machine image readable writable other))
        × (seen p.at_step ≡ watched bitwise lines base p.at_step (state_of machine image readable writable other))
        × Begins (addresses (seen p.at_step).events) (went machine image readable writable goes_one)
        × Begins (addresses (seen p.at_step).events) (went machine image readable writable goes_other))
```

```
pub only_the_exception : (base low : ℕ) (Shared : ℕ → Type 0) (s t : State)
    → base + certificate.main.layout.size < 2 ^ 47
    → Placed base low Shared certificate.main.layout s
    → Comparable base low Shared certificate.main.layout lines certificate.main.start certificate.main.parameters
      certificate.main.arguments s t
    → OffStack base low Shared certificate.main.layout s.core.gpr (reached_by reach 0)
    → Open Shared s.core.gpr (reached_by told 0)
    → Beside Shared s.core.gpr (reached_by apart 0)
    → ((r : ℕ) → s.core.gpr r < 2 ^ 64)
    → Are-given s.core.gpr given s.core.mem
    → Small s.core.mem
    → Bytes-are low begins s.core.mem
    → Tabled base Shared table
    → (taken : ℕ) (one : State) → gets_to lines base taken s ≡ some one
    → one.pc ≡ base + parting
    → (watched bitwise lines base taken s ≡ watched bitwise lines base taken t)
      × ((other : State) × ((gets_to lines base taken t ≡ some other)
        × ((other.pc ≡ base + parting)
        × (((r k : ℕ) → value_of certificate.main.layout at_parting r ≡ frame k → (one.core.gpr r ≡ low + k) × (other.core.gpr r ≡ low + k))
        × ((u : State) → Same-but at_parting low certificate.main.layout Shared other u
          → ((here : Line) → look_up lines parting ≡ some here → Goes-alike here.inst one.core u.core)
          → (steps : ℕ) → watched bitwise lines base steps one ≡ watched bitwise lines base steps u)))))
```

</details>

### ML-KEM-768, the receiver's two operations

These are `mlkem::workflow::alice_decapsulate` and `mlkem::workflow::alice_setup`. The statements are those of [the section above](#x25519mlkem768-where-two-calls-may-part), and what is said there of a parting holds here too. For both, `rdi` has to be 0, which stands for ML-KEM-768 in the library, and the lengths have to be those of that size. The policy is `bitwise`.

**Opening a box.** `alice_decapsulate` gets the private key in `rsi` and its length, 2,400, in `rdx`, the ciphertext in `rcx` and its length, 1,088, in `r8`, and where the shared secret goes in `r9`. Bytes 1,152 to 2,367 of the key are the public key and its hash. Those are public (`told`), and the rest of the key and the ciphertext may differ. `reach` and `apart` are the 32 bytes of the result. One branch is named, the first of the [client's two](#the-clients-last-step): whether a number in the secret part of the key is too large. The same instruction is run when the public vector is read, and the theorem doesn't rule out that two calls part then.

The nodes are 380,810 or 380,831 for each of the four certificates, worked out from 3,093 places. They go down 48,488 to 48,536 bytes. In [`MlKemReceiveExample.antt`](../proof/src/MlKemReceiveExample.antt), `every_side` shows that one of the four fits each stack pointer that keeps to the convention and is at least 48,536. `theorem_applies` has calls that meet all premises for any public part, any secrets and any ciphertext, with fixed pointers, registers and permissions, in each of the four ways. `one_step_on` has two calls that part at the branch. `zeros_return` and `too_large_returns` follow two calls to their return, after 338,876 and 3,656 instructions. By my reading the function gives up on the key in both, so no call that opens a ciphertext has been followed.

**Making a key pair.** `alice_setup` gets the 64 random bytes in `rsi`, where the public key goes in `rdx` and its length, 1,184, in `rcx`, and where the private key goes in `r8` and its length, 2,400, in `r9`. All 64 bytes may differ, and `told` is empty. `reach` and `apart` are the two results. As for [the client's key pair](#the-clients-key-pair), one load is named, where the public seed is first read, and the theorem that counts is the third, `only_the_exception`. In [`MlKemKeysExample.antt`](../proof/src/MlKemKeysExample.antt), `only_the_seed` and `any_other_half` say it for this function. What that section says they don't say holds here too.

The nodes are 197,620 for each of the four certificates, worked out from 2,157 places. They go down 42,312 to 42,360 bytes. `every_side` shows that one of the four fits each stack pointer that keeps to the convention and is at least 42,360. `theorem_applies` and `seed_applies` have calls that meet all premises for any random bytes, in each of the four ways. With zeros in every one of them and with ones, both calls are at the load after 10,452 instructions, both halves of their hashes differ, and after 34,815 the two are at different instructions. So the exception is needed. `zeros_return` follows the first of them to its return after 448,525, and there what it read as its public seed is the last 32 bytes of the public key.

This one needs a rule that the others don't. The function copies the public vector in a loop that starts where the caller's pointer is aligned, and the end of the loop is in a register. Where a range asks for a register to be a certain number, it may now also come from what is known at that place (`noted` in [`Carried.antt`](../proof/src/Carried.antt)).

### ML-KEM-1024

These are the certificates `MlKem1024Send`, `MlKem1024Receive` and `MlKem1024Keys`, for the same functions in the same file as `MlKemSend`, `MlKemReceive` and `MlKemKeys`. The statements, the policy, the named branch and the named load are the same, and so is how far down they go on the stack. In all of them `rdi` has to be 1, which stands for ML-KEM-1024 in the library. The rest are lengths:

| | ML-KEM-768 | ML-KEM-1024 |
| --- | --- | --- |
| `rdi` | 0 | 1 |
| the public key | 1,184 bytes | 1,568 |
| the private key | 2,400 | 3,168 |
| what is public in the private key (`told`) | 1,152 to 2,367 | 1,536 to 3,135 |
| the ciphertext | 1,088 | 1,568 |
| nodes for the sender | 249,875 | 349,243, from 3,507 places |
| nodes for the receiver | 380,810 or 380,831 | 516,576 or 516,604, from 4,657 |
| nodes for a key pair | 197,620 | 293,674, from 3,598 |

The three examples have what those for ML-KEM-768 have. The sender's call with a key whose numbers are all too large returns after 3,844 instructions. The receiver's two calls are at the branch after 3,617 and part there. They return after 548,207 and 3,656. The two that make a key pair are at the load after 10,452, and are at different instructions after 34,815. I followed the first of them to its return only outside the proof, where I counted 703,165. AnTT's check of a statement about it ran past its limit of 8 GB, so there is no `zeros_return` here. For ML-KEM-768 that is what shows that the seed read at the load ends up in the public key. For ML-KEM-1024 it is my reading of the same code.

### ML-KEM-768 encapsulation

This is the step inside that makes the ciphertext, `encapsulate_ex`, for a key that has been read in already. It gets the key in `rdi`, the 32 random bytes in `rsi`, where the shared secret goes in `rdx` with its length in `rcx`, and where the ciphertext goes in `r8` with its length in `r9`. The four pointers are the same in the two calls, and the lengths are 32 and 1,088. The random bytes may differ, and so may the key in all but bytes 1 to 5, which are `given` and `told` as for decapsulation, except where they overlap something public or the return address. Nothing is said of byte 13,959, as this step has no use for the private part.

`reach` and `apart` have two ranges, the 32 bytes of the shared secret and the 1,088 of the ciphertext. The ciphertext is sent, so it is public in the end. While the function runs it is treated as secret, which asks more of the function, not less. It does mean that the caller can't count those bytes as public in the statement.

Both statements read as for `decapsulate`, and the policy is `bitwise` too. The nodes are 185,589 for each of the four certificates, worked out from 178 places. There are four because the function rounds its stack pointer down to a multiple of 64, and they go down 14,216 to 14,264 bytes.

In [`MlKemEncapsExample.antt`](../proof/src/MlKemEncapsExample.antt), `every_side` shows that one of the four certificates fits each stack pointer that keeps to the convention and is at least 14,264. `theorem_applies` has calls that meet all premises for any random bytes and any two keys with those five bytes, with fixed pointers, registers and permissions, in each of the four ways. `whole_run` follows one call with a made-up key, which returns after 194,423 instructions and says that there was no error. `is_needed` shows that a call with a key that has 11 in place of 10 leaves within 1,300 instructions and looks different.

### Inside a finished program

[`finished/program.elf`](../finished/program.elf) is rattle-x25519mlkem768's `cli`, from the same commits as `mlkem/library.elf`, built by the same compiler at the same level, also with the proofs of correctness switched off. Its SHA-256 is `f78f8007291478c88d48ac9bf54b8e184f4a64b8a6a35ecc2049c77c7d67b5ba`. [`scripts/finished.py`](../scripts/finished.py) checks the theorems [above](#x25519mlkem768-where-two-calls-may-part) for `client_share`, `server_respond` and `client_finish` as they are in it.

- **The client's two.** The functions that they use have the same names, lengths and instructions as in the library, but for how far jumps and constants are. The script moves the eight certificates: each place in the code goes to the same place in the function of the same name, and the bytes are those of the program. Nothing rests on this being right. `audit.py` compares the bytes with the program, and AnTT checks the outcome like any other certificate.
- **The server's.** `x25519mlkem768::combine::server_respond` is inlined into `server_respond`, which has 2,002 bytes instead of 973. Its four certificates, in [`finished/`](../finished), come from a new search. The branch where two calls may part is the same question, whether all bytes of what X25519 gives are zero, 485 bytes into the function. Its part of the stack goes 192, 192, 128 and 192 bytes further down, for the four ways that the stack can lie.
- **What each claims** is what the one for the library claims, but for these places and depths. The script compares them.
- **What isn't shown.** That the program's own calls meet the conditions, such as that the buffers don't overlap. Nor that the conditions can be met here: [the examples](#x25519mlkem768-where-two-calls-may-part) show that for the library's code only. Nothing is said of the rest of the program.

With a program and a folder, the script moves what it can of the 44 certificates for ML-KEM and X25519MLKEM768 to another program, and says why where it can't. `scripts/verify.py` then checks them.

### Without `andps`, `andnps` and `orps`

[`steady/compiler.patch`](../steady/compiler.patch) makes Rattle's compiler write `pand`, `pandn`, `por` and `pxor` where it wrote `andps`, `andnps`, `orps` and `xorps`. One of the nine files that it changes is the compiler's code. The others say the same in Rattle's specifications and proofs. [`steady/library.elf`](../steady/library.elf) is what the changed compiler makes of the source of `mlkem/library.elf`. [`scripts/steady.py`](../scripts/steady.py) applies the patch to a copy of Rattle, puts the bytes of the new program in the 24 certificates for ML-KEM and X25519MLKEM768, checks with `audit.py` that each claims what it did, and has AnTT check them and the examples against the changed model.

- **The theorems and the policy keep their names, and mean something else.** Rattle's model has one name, `Andps`, for the operation. The patch changes which bytes that stands for. So `bitwise` still allows `Andps`, and under the changed model that is `pand`: Rattle's simpler model has no bytes for `andps` any more. The script checks which bytes the four operations have there, and AnTT has to refuse a certificate with the old program's bytes.
- **What is on Intel's list.** I looked up each of the 10,373 instructions that the 24 certificates go over, by the names that LLVM's disassembler gives them. Jumps, calls and returns aren't on the list. The observer sees where they go. All others are listed, some under another name for the same instruction (`cmovae` as `cmovnb`), except `vmovups`, which is listed as `movups`. `vxorps`, which was another such case, is gone. The script doesn't do this part.
- **What changed in the code.** 296 instructions, at the same addresses and with the same lengths: 174 `vandps`, 10 `vorps` and 112 `vxorps` became `vpand`, `vpor` and `vpxor`. Besides them only the 8 bytes of the build ID differ. The script checks this, but not how many there are of each kind. The compiler without the patch gives `mlkem/library.elf` again, byte for byte, so the patch is the only cause.
- **What isn't checked here.** Not that the changed compiler is right: AnTT checks these bytes, not the compiler that wrote them. Nor the rest of Rattle's proofs with the patch, but for those that the theorems here use. The script doesn't build the compiler, so that `steady/library.elf` comes from it is my word. I built only the 13 of the compiler's 209 parts that the change reaches, with the compiler that Rattle's `bootstrap.sh` makes from the same commit, and took the others from there.

### What it doesn't give

- Neither theorem says that a run gets to the end. Both runs could fault, at the same step. For the three functions of X25519MLKEM768 that is so up to where they part.
- The watch ends when the function returns, or goes to `_overflow`, which is where Rattle's own check of the stack leads. That check compares the stack pointer with `r15`.
- `all_pointed`, `all_ranged`, `all_inside`, `all_across`, `all_numbered`, `all_carried`, `all_carried_along`, `all_followed`, `check` and the other tests in the file are computed by AnTT on each certificate. They say nothing about other code.

## How the proof goes

1. **The checker** (`check`) goes through a certificate. For each instruction the certificate says which registers and stack bytes are the same in both runs, and which addresses are known. The checker computes what is left after the instruction and compares. It refuses if an address, a branch or an operand that shows could depend on a secret.
2. **Soundness.** If it accepts, two runs that start alike stay alike, by induction on the steps. For X25519, the certificate has a part for each function, so one that is called a hundred times is checked once.
3. **Both fault or neither** (`flags_settled`, `are_inside`). `exec` has no result for some steps, for example one that uses a flag that Intel leaves undefined. Runs that use the same addresses, and settled flags, have a result at the same steps. So the theorem needs no premise about faults.
4. **Stores through pointers** (`all_pointed`). A function writes its result where the caller says. If that were on its own stack, a secret could go over something that it relies on. Each function lists the bytes that it writes through its parameters. At each call AnTT computes that what is handed over is clear of what the calling functions still need. Only the first function's pointers are left as a premise.
5. **Loads and stores in ranges** (`all_ranged`), for SHA-3 in place of 4. At each instruction the certificate says what is known of the registers: that one still holds a pointer as it was passed, or that an index is below the length, which AnTT works out from the comparisons in the code. It says the same of what the function has saved on its stack, so an index is still known to be in range after the call that stirs the state. And it says how the number in memory and the registers stand to the rule, if there is one, and for `append` and the whole hash how much of the message is left. The test for the whole hash is `all_inside`, which takes the place of `all_ranged`, and that for Ed448's `sign` is `all_across`, which also does what 4 does. For ML-KEM it is `all_numbered`, which does what 4 does and also asks that loads and stores marked as public or not are among the bytes that the caller speaks for, that no store goes to anything public, and that a load that is said to give a number reads bytes that the caller gave. For the sender's whole operation it is `all_carried`, which also follows copies of known numbers, and allows an index that is only known to be below a limit. For X25519MLKEM768 it is `all_carried_along`, which also allows a few named branches to go by something secret, and follows single bytes that are the same in both. From that AnTT computes that each load of something public, and each store, stays in its range. The function that is called is followed as if its code stood at the call.
6. **The processor** (`are_real`, `spelled`). Rattle proves that when `exec` has a result, the processor's step agrees with it. This proof uses that theorem as it is.

| Files in `proof/src` | |
| --- | --- |
| `Watched`, `Statement`, `Steady` | what a watcher sees, what the theorem says, which instructions count as steady: **read these first** |
| `Checker`, `Known`, `Text` | the checker, what it knows at each place, and the encoding of the bytes |
| `Relation`, `Reading`, `Writing`, `Outcomes`, `Steps`, `Moves`, `Weaken`, `Untouched` | each instruction keeps two runs alike |
| `Calls`, `Sound`, `Discharge`, `Pointed`, `Unmarked` | whole runs, calls, and stores through pointers |
| `Bounds`, `Spilled`, `Given`, `Branch`, `Counted`, `Remaining`, `Ranged` | what is known of indexes, in registers, on the stack and by a rule about a number in memory, how much of a message is left, and loads and stores in ranges |
| `Seen`, `Settled`, `Ready`, `LabelCheck`, `LabelsHold`, `Level`, `Alongside`, `Together` | flags, faults, and the theorem on `exec` |
| `LinesCheck`, `There`, `Ordinary`, `Lines`, `Addresses`, `Processor` | from `exec` to the processor |
| `Exact`, `Inside` | what is known exactly, and a state that a function keeps on its own stack |
| `Across`, `Resting`, `Restart` | a state on its own stack together with calls to functions that have parts of their own, and following one length after another |
| `Returned` | what holds of the number in memory once a call has returned |
| `Opened`, `GivenBytes`, `Unwritten`, `Numbered`, `Unroll`, `Followed`, `Bitwise` | public bytes at fixed places, bytes that the caller gives a value, that no store changes them, the theorem for that, how nodes are computed and that there is one at every instruction, and the looser policy |
| `Copied`, `Within`, `Carried`, `Carrying` | known numbers that are copied, also through vector registers, loads and stores at an index that is only known to be below a limit, the theorem for both, and how what is known there is computed |
| `Outward`, `Parting` | stores through a pointer at an index of which only a limit is known, and two runs that go the same way at a few branches or loads, or part at one of them |
| `Swapped` | two runs that may part at one load, and that nothing shows of what isn't the same but for what it reads |
| `SameBytes`, `Bytewise`, `Following` | single bytes that are the same in both runs, what the checker asks of them, and how they are computed |
| `X25519`, `PublicKey`, `Ed448Key8` to `Ed448Sign56`, `MlKem8` to `MlKem56`, `MlKemEncaps8` to `MlKemEncaps56`, `MlKemSend8` to `MlKemSend56`, `MlKemReceive8` to `MlKemReceive56`, `MlKemKeys8` to `MlKemKeys56`, `Server8` to `Server56`, `Client8` to `Client56`, `ClientKeys8` to `ClientKeys56`, `Hash`, `Append`, `AppendReturned`, `AppendLanes`, `AppendByte`, `AppendBytes`, `ExtractLanes` | the results |
| `ExampleCode`, `Example`; `Ed448KeyExample`, `Ed448SignExample`, `MlKemExample`, `MlKemEncapsExample`, `MlKemSendExample`, `MlKemReceiveExample`, `MlKemKeysExample`, `ServerExample`, `ClientExample`, `ClientKeysExample`, `HashExample`, `AppendExample`, `AppendLanesExample`, `AppendByteExample`, `AppendBytesExample`, `ExtractLanesExample` | the examples |

## What has to be trusted

- **AnTT**, with its built-in arithmetic. It reports that nothing is assumed.
- **Rattle's model of the processor**, and that a real one shows no more than the watcher sees.
- **The list of steady instructions** (`listed` in `Steady.antt`). It goes by name, and lists what is refused. The X25519 code uses moves, `mulx` and `imul`, additions and subtractions with and without carry, bitwise operations, comparisons, shifts by constants and one `shrx`, `setcc`, `cmovcc`, and vector moves with a few vector operations. Intel's list has `movups` and `xorps` but, when read on 21 December 2026, not `vmovups` and `vxorps`. The proof accepts those on the strength of the shorter names. On what may be secret, the SHA-3 code uses only moves, `xor`, `andn` and `rorx`, and in `append`, `append_byte`, `append_bytes` and the whole hash also `shlx`. The whole hash uses `shrx` too, and moves the result with `vmovups`. It and `append` also clear a vector register with `vxorps`. Ed448 uses nothing beyond the kinds of instruction named here. ML-KEM also adds, subtracts, multiplies, shifts, packs, widens and moves about whole numbers in vector registers, all of which were on the list when it was read on 23 December 2026. It uses `vmovss` too, where the list has `movss`. And it uses `andps` and `orps`, which aren't on the list in any form ([above](#ml-kem-768-decapsulation)).
- **For the changed compiler, all of [`steady/compiler.patch`](../steady/compiler.patch).** It changes Rattle's model, so it changes what the theorems [there](#without-andps-andnps-and-orps) are about: which bytes the four operations have, and that they work on lanes of 64 bits instead of 32, which gives the same bits. `steady.py` checks the bytes and which files change, and the rest is for you to read.
- **`scripts/audit.py`**, which compares the bytes in the certificates with the libraries, and checks the parts of each that belong to the statement. The bytes are those of whole functions. The proof doesn't go over an instruction that it shows neither call to come to, and the script says how many bytes that is: 5 for the whole hash, 707 for `public_key`, 1,293 for `sign`, and 8,423, 7,142, 12,305, 12,777, 13,577 and 9,639 for ML-KEM's `decapsulate`, `encapsulate_ex` and `bob_encapsulate` and for `server_respond`, `client_finish` and `client_share`, where much of the code is for other sizes. All that isn't data has to be as in [`scripts/frame.antt`](../scripts/frame.antt), in [`scripts/frame-ranges.antt`](../scripts/frame-ranges.antt) for a certificate with ranges, in [`scripts/frame-state.antt`](../scripts/frame-state.antt) for the whole hash, in [`scripts/frame-across.antt`](../scripts/frame-across.antt) for Ed448's `sign`, in [`scripts/frame-numbers.antt`](../scripts/frame-numbers.antt) for ML-KEM, in [`scripts/frame-copies.antt`](../scripts/frame-copies.antt) for the sender's whole operation, in [`scripts/frame-parting.antt`](../scripts/frame-parting.antt) for `server_respond` and `client_finish`, or in [`scripts/frame-once.antt`](../scripts/frame-once.antt) for `client_share`, and the data can only be written with numbers, names like `Op.Mov` and a short list of words, so that it can't change what any of them means. AnTT never sees the libraries.
- **The statement itself.** A proof is only as good as what it says, so please read it.

The analysis in the certificates doesn't have to be trusted, nor the tools that wrote them (the [one here](../search/README.md) for X25519 and ML-KEM, where I said by hand what the public sizes are, others for SHA-3 and Ed448, for which I chose the rules, or where the state is, by hand, and one for the sender's whole ML-KEM operation and for X25519MLKEM768, where I said by hand which places may be named), nor the compiler. Some parts of the certificate do belong to the statement: where the code starts, what is public, where the watch may end, how much stack is the function's own, where the result goes, the three lists of ranges, the table, the rule, the places where two calls may part, and the bytes and numbers that the caller has to see to. `scripts/audit.py` checks that they are what this page says. `at_parting` belongs to the third theorem for `client_share`. The script doesn't show it, as AnTT checks that it is what the certificate proves to be the same there. It only looks up where the stack pointer is, to say where the load reads.

## The libraries

`x25519/library.elf` was compiled by Rattle at the commit in `scripts/setup.sh`, with `--unproved -O3`, from rattle-x25519 at the commit in [NOTICE](../NOTICE). A function was added to the end of each module that mentions the module's functions, so that the compiler keeps them. No function was edited. Compiling needs Rattle's whole toolchain, which takes hours to build, so there is no script for it here. Its SHA-256 is `4dffb912b2e606a4e3c1ca7b9558fba06c71f3bee812112f0fe4329aede702fc`.

`sha3/library.elf` was made in the same way from rattle-sha3, at the commit in NOTICE. Its SHA-256 is `7926de036846c93e350f38770e59a8e69ec65ec9651adc8a9b7a6af0224b4d28`.

`ed448/library.elf` was made in the same way from rattle-ed448, at the commit in NOTICE, with the version of rattle-sha3 that it brings. Its SHA-256 is `48c341652e52f2d1755dd1b893c157d4a8c4cb5716e3fcf3cf91db9be78386ce`.

`mlkem/library.elf` was made in the same way from rattle-x25519mlkem768, which has rattle-mlkem compiled in, at the commits in NOTICE. Those of the libraries that it brings are the ones given there, not the ones that it names itself. Its SHA-256 is `086fbfef0dfe8dd69a0d893c503620e17df6cf2407e27c182e26f2967520e6ed`.

## Related work

- [s2n-bignum](https://github.com/awslabs/s2n-bignum) is the closest, and goes further in one way. It has HOL Light proofs that x86 and Arm routines, whole X25519 among them, are constant-time ([paper](https://arxiv.org/abs/2505.14348)) and also correct. The routines are written by hand in assembly, with a proof script for each.
- [Barthe and others (CCS 2014)](https://inria.hal.science/hal-01101950/document) verify a type system for constant time in Coq, on a language of the CompCert compiler just above assembly.
- [Barthe and others (POPL 2020)](https://eprint.iacr.org/2019/926) prove that a version of CompCert preserves constant time.

Here one verified checker runs on the bytes that an ordinary optimizing compiler wrote, with no proof script for any of the functions, and on the processor model where that compiler's own proof ends (there, for the addresses of instructions only). A search found no earlier work on constant time for Rattle. That isn't proof that there is none.
