#!/usr/bin/env node
// Looks for a certificate that a compiled function is constant-time. The answer isn't to be trusted before
// scripts/verify.py has gone over it.
//
// usage: node search/find.mjs PROGRAM                         lists the functions of a program that Rattle compiled
//        node search/find.mjs PROGRAM FUNCTION CERTIFICATE    writes a certificate for one, by name or address
import { readFileSync, writeFileSync } from 'node:fs';
import { EXITS, PARAMETERS } from './analyse.mjs';
import { certificate } from './certificate.mjs';
import { functions } from './decode.mjs';
import { search } from './infer.mjs';

const stop = message => {
  console.error(`find: ${message}`);
  process.exit(1);
};
const [program, name, output, ...rest] = process.argv.slice(2);
if (!program || (name && !output) || rest.length) stop('usage: node search/find.mjs PROGRAM [FUNCTION CERTIFICATE]');

const attempt = (what, f) => {
  try {
    return f();
  } catch (e) {
    return stop(`${what}: ${e.message}`);
  }
};

const all = attempt(`can't read ${program} as a program with symbols`, () => functions(readFileSync(program)));
if (!name) {
  for (const f of all.sort((a, b) => a.address - b.address)) console.log(`${f.address}\t${f.size} bytes\t${f.name}`);
  process.exit(0);
}
// One function can have more than one name.
const matches = [...new Map(all.filter(f => f.name === name || String(f.address) === name).map(f => [f.address, f])).values()];
if (!matches.length) stop(`${program} has no function ${name}`);
if (matches.length > 1)
  stop(`${name} is the name of ${matches.length} functions. Give one's address: ${matches.map(f => f.address).join(', ')}`);

if (EXITS.test(matches[0].name)) stop(`${name} is where a program gives up, so there is nothing to show`);

// A function that rounds its stack pointer uses the stack in one of four ways, by what the pointer leaves when divided by 64.
// Each needs its own certificate.
const [entry] = matches,
  found = new Map([[8, search(all, entry)]]);
if (found.get(8).parts?.[0].tilt !== undefined) for (const tilt of [24, 40, 56]) found.set(tilt, search(all, entry, tilt));

for (const { why, loads } of found.values())
  if (why) {
    console.error(`No certificate for ${entry.name}: ${why}.`);
    for (const l of loads.slice(0, 20))
      console.error(`  ${l.fn}+${l.at} reads ${l.size} bytes${l.from ? ` at ${l.from}` : ''}`);
    if (loads.length > 20) console.error(`  and ${loads.length - 20} more`);
    console.error("This says what the search couldn't do. It doesn't show that the function leaks.");
    process.exit(1);
  }

const files = [...found].map(([tilt, answer]) => {
  const file = found.size === 1 ? output : output.replace(/(\.antt)?$/, `-${tilt}$1`);
  attempt(`can't write ${file}`, () => writeFileSync(file, certificate(all, answer)));
  return file;
});
const { parts } = found.get(8);
console.log(`Found a certificate for ${entry.name}${parts.length > 1 ? `, with ${parts.length} functions` : ''}.`);
console.log(
  `It needs these to be the same in both calls: ${
    [...parts[0].registers.map(r => PARAMETERS[r]), ...parts[0].stack.map(i => `parameter ${i + 1} on the stack`)].join(', ') ||
    'no parameters'
  }. The rest may be secret.`,
);
console.log(`It isn't checked yet. Next:\n  scripts/verify.py ${program} ${files.join(' ')}`);
