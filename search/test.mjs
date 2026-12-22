// Checks that a function with two names, or one that calls such a function, gets the same certificate as with one name.
//
// usage: node search/test.mjs
import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import { certificate } from './certificate.mjs';
import { functions } from './decode.mjs';
import { search } from './infer.mjs';

const all = functions(readFileSync(new URL('../x25519/library.elf', import.meta.url)));
const twice = [...all, ...all.map(f => ({ ...f, name: `${f.name}_too` }))];
for (const name of ['x25519::lowstar::endianness::load64_le', 'x25519::curve25519_51::secret_to_public']) {
  const entry = all.find(f => f.name === name);
  assert(certificate(twice, search(twice, entry)) === certificate(all, search(all, entry)), `${name} differs with two names`);
}
console.log('Two names for a function make no difference.');
