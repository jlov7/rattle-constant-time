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
