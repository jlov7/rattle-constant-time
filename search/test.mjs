// Checks that a function with two names, or one that calls such a function, gets the same certificate as with one name, and that
// what can't be put into a certificate with known sizes is refused here and not only by AnTT.
//
// usage: node search/test.mjs
import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import { certificate } from './certificate.mjs';
import { functions } from './decode.mjs';
import { search } from './infer.mjs';
import { follow } from './turns.mjs';

const all = functions(readFileSync(new URL('../x25519/library.elf', import.meta.url)));
const twice = [...all, ...all.map(f => ({ ...f, name: `${f.name}_too` }))];
for (const name of ['x25519::lowstar::endianness::load64_le', 'x25519::curve25519_51::secret_to_public']) {
  const entry = all.find(f => f.name === name);
  assert(certificate(twice, search(twice, entry)) === certificate(all, search(all, entry)), `${name} differs with two names`);
}
console.log('Two names for a function make no difference.');

const why = (name, numbers, bytes = []) => {
  const entry = all.find(f => f.name === name);
  return follow(all, entry, { numbers: new Map(numbers), bytes, loops: [] }).why;
};
assert(why('x25519::fstar::uint64::eq_mask', [[8, '5']]) === undefined);
assert.match(why('rattle_copy', [[2, '100']]), /through a pointer that isn't a parameter/);
assert.match(why('x25519::lowstar::endianness::store64_le', [], [[7, 0, 1]]), /may write over the byte at rdi\+0/);
console.log('What a certificate with known sizes has no words for is refused.');

// Small programs, for what the search works out from numbers. The two returns at the end tell which way the branch goes.
const run = (code, bytes = []) => {
  const entry = { name: 'small', address: 0, size: code.length, bytes: Uint8Array.from(code) };
  return follow([entry], entry, { numbers: new Map(), bytes, loops: [] });
};
const BRANCH = [0x74, 0x01, 0xc3, 0xc3]; // je +1; ret; ret
// mov eax, 256; add al, 1; cmp rax, 1: the upper bits of the register stay, so they differ.
const narrow = run([0xb8, 0, 1, 0, 0, 0x80, 0xc0, 1, 0x48, 0x83, 0xf8, 1, ...BRANCH]);
assert.equal(narrow.why, undefined);
assert(narrow.sides.every(side => side.lines.has(14) && !side.lines.has(15)));
console.log('A write to a part of a register leaves the rest of it.');

// lea rax, [rdi+8]; movzx eax, byte [rax-4]; cmp eax, 3: the checker loses track of a pointer that moves back.
const back = run([0x48, 0x8d, 0x47, 8, 0x0f, 0xb6, 0x40, 0xfc, 0x83, 0xf8, 3, ...BRANCH], [[7, 4, 3]]);
assert.match(back.why, /what is read from memory/);
// Both ways after `test rdi, rdi`: mov eax, 4; shr eax, 2. A certificate has no words for flags of which one is open.
const shift = [0xb8, 4, 0, 0, 0, 0xc1, 0xe8, 2];
const open = run([0x48, 0x85, 0xff, 0x74, 10, ...shift, 0xeb, 8, ...shift, ...BRANCH]);
assert.match(open.why, /only some of the flags/);

// The rest was found by comparing with AnTT on random programs. How many ways the code goes at a branch after it, or why not.
const LEA = [0x48, 0x8d]; // lea, 64 bits
const APART = [...LEA, 0x4c, 0x24, 0xe8, 0x48, 0x2b, 0xc1, 0x48, 0x83, 0xf8]; // lea rcx, [rsp-24]; sub rax, rcx; cmp rax, ...
const FIVE = [0xb8, 5, 0, 0, 0]; // mov eax, 5
for (const [what, code, answer, jump = 0x74] of [
  ['lea rax, [rdi+8]; sub rax, rdi; cmp rax, 8', [...LEA, 0x47, 8, 0x48, 0x2b, 0xc7, 0x48, 0x83, 0xf8, 8], 2],
  ['lea rax, [rsp-8], which is 16 above rsp-24', [...LEA, 0x44, 0x24, 0xf8, ...APART, 16], 1],
  ["lea rax, [rsp+100], above the function's own part of the stack", [...LEA, 0x44, 0x24, 100, ...APART, 124], 2],
  ['mov [rsp+16], rax, above it too', [...FIVE, 0x83, 0xf8, 5, 0x48, 0x89, 0x44, 0x24, 16], /not at a place that is known/],
  ['neg eax', [...FIVE, 0xf7, 0xd8], 1],
  ['cmp eax, 5; rol eax, 3, which leaves the zero flag', [...FIVE, 0x83, 0xf8, 5, 0xc1, 0xc0, 3], 1],
  ['imul eax, eax, 4, and jo', [...FIVE, 0x6b, 0xc0, 4], 1, 0x70],
  ['not eax', [...FIVE, 0xf7, 0xd0], /has no words for/],
  ['sar eax, 1', [...FIVE, 0xc1, 0xf8, 1], /has no words for/],
  ['cmp eax, 5; adc eax, 1', [...FIVE, 0x83, 0xf8, 5, 0x83, 0xd0, 1], /has no words for/],
  ['lea rax, [rsp]; and eax, 31; cmp eax, 8', [...LEA, 0x04, 0x24, 0x83, 0xe0, 31, 0x83, 0xf8, 8], /how the stack is aligned/],
]) {
  const { why, sides } = run([...code, jump, 1, 0xc3, 0xc3]);
  if (typeof answer !== 'number') assert.match(why ?? 'found', answer, what);
  else {
    assert.equal(why, undefined, what);
    for (const side of sides) assert.equal([...side.lines.keys()].filter(pc => pc >= code.length + 2).length, answer, what);
  }
}
console.log('Numbers, flags and places on the stack are known where the checker knows them.');

// mov eax, edi; xor edx, edx; div rsi: how long a division takes depends on both numbers, so neither may be secret.
const divides = [0x8b, 0xc7, 0x33, 0xd2, 0x48, 0xf7, 0xf6, 0xc3];
const { why: undivided, registers } = run(divides);
assert.equal(undivided, undefined);
assert(registers.has(7) && registers.has(6));
const entry = { name: 'small', address: 0, size: divides.length, bytes: Uint8Array.from(divides) };
assert.deepEqual([...search([entry], entry).parts[0].registers].sort(), [6, 7]);
console.log('What a division works on has to be the same in both calls.');

// Two calls to `mov eax, edi; ret`, each with a branch on eax after it: test eax, eax; je +2; xor ecx, ecx.
const calls = [59, 48].flatMap(far => [0xe8, far, 0, 0, 0, 0x85, 0xc0, 0x74, 2, 0x33, 0xc9]);
const [caller, callee] = [[0, [...calls, 0xc3]], [64, [0x8b, 0xc7, 0xc3]]].map(([address, code]) => ({
  name: `at ${address}`,
  address,
  size: code.length,
  bytes: Uint8Array.from(code),
}));
const { parts } = search([caller, callee], caller);
assert.deepEqual([parts.length, parts[0].registers], [2, [7]]);
console.log('Two calls to one function may need the same result to be the same.');
