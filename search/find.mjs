#!/usr/bin/env node
// Looks for a certificate that a compiled function is constant-time. The answer isn't to be trusted before
// scripts/verify.py has gone over it.
//
// usage: node search/find.mjs PROGRAM                         lists the functions of a program that Rattle compiled
//        node search/find.mjs PROGRAM FUNCTION CERTIFICATE    writes a certificate for one, by name or address
//
// If you know the lengths and other public numbers that the function works with, it can follow every loop turn by turn. Say them,
// as often as needed, after the rest:
//        --number r9=1088          this parameter holds this number
//        --byte rdi+1=3            this byte in memory, so far from where a parameter points, holds this number
//        --keep-loops NAME         don't do so for the loops of this function, which would make too many steps
import { readFileSync, writeFileSync } from 'node:fs';
import { EXITS, PARAMETERS } from './analyse.mjs';
import { certificate } from './certificate.mjs';
import { functions } from './decode.mjs';
import { search } from './infer.mjs';
import { follow, followed } from './turns.mjs';

const stop = message => {
  console.error(`find: ${message}`);
  process.exit(1);
};
const usage =
  'usage: node search/find.mjs PROGRAM [FUNCTION CERTIFICATE [--number REGISTER=N] [--byte REGISTER+PLACE=N] [--keep-loops NAME]]';
const [program, name, output, ...rest] = process.argv.slice(2);
if (!program || (name && !output) || rest.length % 2 || output?.startsWith('--')) stop(usage);

const known = { numbers: new Map(), bytes: [], loops: [] };
const register = said =>
  Number(
    Object.keys(PARAMETERS).find(r => PARAMETERS[r] === said) ??
      stop(`${said} isn't a register that a parameter comes in: ${Object.values(PARAMETERS).join(', ')}`),
  );
for (let i = 0; i < rest.length; i += 2) {
  const [option, said] = rest.slice(i, i + 2);
  if (option === '--keep-loops') known.loops.push(said);
  else if (option === '--number') {
    const [, r, n] = said.match(/^(\w+)=(\d+)$/) ?? stop(`can't read ${said}. It should be like r9=1088`);
    if (BigInt(n) >= 1n << 64n) stop(`${n} doesn't fit into a register`);
    if (known.numbers.has(register(r))) stop(`${r} is said twice`);
    known.numbers.set(register(r), n);
  } else if (option === '--byte') {
    const [, r, place, n] = said.match(/^(\w+)\+(\d+)=(\d+)$/) ?? stop(`can't read ${said}. It should be like rdi+1=3`);
    if (n > 255) stop(`${n} doesn't fit into a byte`);
    if (known.bytes.some(b => b[0] === register(r) && b[1] === Number(place))) stop(`${r}+${place} is said twice`);
    known.bytes.push([register(r), Number(place), Number(n)]);
  } else stop(usage);
}
for (const [r] of known.bytes) if (known.numbers.has(r)) stop(`${PARAMETERS[r]} can't be a number and point to bytes`);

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

const fail = ({ why, loads }) => {
  console.error(`No certificate for ${matches[0].name}: ${why}.`);
  for (const l of loads.slice(0, 20)) console.error(`  ${l.fn}+${l.at} reads ${l.size} bytes${l.from ? ` at ${l.from}` : ''}`);
  if (loads.length > 20) console.error(`  and ${loads.length - 20} more`);
  console.error("This says what the search couldn't do. It doesn't show that the function leaks.");
  process.exit(1);
};
const write = (tilt, text) => {
  const file = tilt === null ? output : output.replace(/(\.antt)?$/, `-${tilt}$1`);
  attempt(`can't write ${file}`, () => writeFileSync(file, text));
  return file;
};
const say = (registers, stack, files) => {
  console.log(
    `It needs these to be the same in both calls: ${
      [...registers.map(r => PARAMETERS[r]), ...stack.map(i => `parameter ${i + 1} on the stack`)].join(', ') || 'no parameters'
    }. The rest may be secret.`,
  );
  console.log(`It isn't checked yet. Next:\n  scripts/verify.py ${program} ${files.join(' ')}`);
};

if (rest.length) {
  for (const loop of known.loops) if (!all.some(f => f.name === loop)) stop(`${program} has no function ${loop}`);
  // A function can have more than one name, and any will do.
  const kept = new Set(all.filter(f => known.loops.includes(f.name)).map(f => f.address));
  known.loops = all.filter(f => kept.has(f.address)).map(f => f.name);
  const answer = follow(all, matches[0], known);
  if (answer.why) fail(answer);
  const texts = followed(all, answer),
    files = answer.sides.map(({ tilt }, i) => write(tilt, texts[i]));
  console.log(`Found certificates for ${matches[0].name}, with ${Math.max(...answer.sides.map(s => s.total))} steps to go over.`);
  console.log(
    `They only speak of calls with ${rest.filter((_, i) => i % 2 && rest[i - 1] !== '--keep-loops').join(', ') || 'no numbers given'}.`,
  );
  say(
    [...answer.registers].filter(r => PARAMETERS[r]).sort((a, b) => a - b),
    [],
    files,
  );
  process.exit(0);
}

// A function that rounds its stack pointer uses the stack in one of four ways, by what the pointer leaves when divided by 64.
// Each needs its own certificate.
const [entry] = matches,
  found = new Map([[8, search(all, entry)]]);
if (found.get(8).parts?.[0].tilt !== undefined) for (const tilt of [24, 40, 56]) found.set(tilt, search(all, entry, tilt));

for (const answer of found.values()) if (answer.why) fail(answer);

const files = [...found].map(([tilt, answer]) => write(found.size === 1 ? null : tilt, certificate(all, answer)));
const { parts } = found.get(8);
console.log(`Found a certificate for ${entry.name}${parts.length > 1 ? `, with ${parts.length} functions` : ''}.`);
say(parts[0].registers, parts[0].stack, files);
