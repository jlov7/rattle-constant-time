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
console.log('What the checker would lose track of is refused.');
