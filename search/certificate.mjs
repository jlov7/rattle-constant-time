// Writes what the search found as a file for AnTT: the frame that all certificates share (scripts/frame.antt), with the
// data filled in. Nothing rests on this. AnTT refuses data that is wrong, and scripts/audit.py reads the file again.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const FRAME = readFileSync(join(import.meta.dirname, '../scripts/frame.antt'), 'utf8');

const list = items => (items.length ? `[ ${items.join(', ')} ]` : '[]');
// A balanced tree of [number, text], in order of the numbers.
export function tree(items, pad = '  ') {
  if (!items.length) return 'leaf';
  const middle = items.length >> 1,
    [key, value] = items[middle];
  if (items.length === 1) return `(fork ${key} ${value} leaf leaf)`;
  const side = items => `\n${pad} ${tree(items, pad + ' ')}`;
  return `(fork ${key} ${value}${side(items.slice(0, middle))}${side(items.slice(middle + 1))})`;
}
const byNumber = (a, b) => a[0] - b[0];
const trimmed = (items, none) => items.slice(0, items.findLastIndex(item => item !== none) + 1);

// ## Lists that end the same way
//
// The states of nearby nodes have much in common. Each end of a list that more than one of them has gets a name, s1, s2, ...
class Tails {
  all = [{ id: 0, uses: 2 }];
  #known = new Map();

  // Gives a mark to be replaced by `fill`, once it is known which ends are shared.
  add(items, type) {
    let tail = this.all[0];
    for (const head of items.toReversed()) {
      const key = `${type}${head}|${tail.id}`;
      let longer = this.#known.get(key);
      if (!longer) {
        longer = { id: this.all.length, type, head, rest: tail, uses: 0 };
        this.#known.set(key, longer);
        this.all.push(longer);
        tail.uses++;
      }
      tail = longer;
    }
    tail.uses++;
    return `@${tail.id}@`;
  }
  #spell(tail, isDefinition = false) {
    const heads = [];
    for (let first = isDefinition; tail.id && (first || tail.uses === 1); tail = tail.rest, first = false) heads.push(tail.head);
    const end = tail.id ? 's' + tail.id : '[]';
    if (!heads.length) return end;
    const spelled = `${heads.join(' ∷ ')} ∷ ${end}`;
    return isDefinition ? spelled : `(${spelled})`;
  }
  fill(text) {
    return text.replace(/@(\d+)@/g, (_, id) => this.#spell(this.all[id]));
  }
  definitions() {
    const shared = this.all.filter(tail => tail.id && tail.uses > 1);
    return shared.map(tail => `abbrev s${tail.id} : List ${tail.type}\ns${tail.id} = ${this.#spell(tail, true)}`).join('\n');
  }
}

// ## Flags that Intel defines
//
// Some instructions leave flags undefined. The certificate says at each node which flags are defined whichever way a run
// came. This follows `after_inst` in proof/src/Settled.antt.
const [C, P, Z, S, O] = [1, 2, 4, 8, 16],
  ALL = 31;
export const EVERY_FLAG = ALL,
  bitsOf = flags => `(b ${[C, P, Z, S, O].map(f => !!(flags & f)).join(' ')})`;
export function definedAfter(text, before) {
  if (/^Inst\.Sync SyncOp\.(Add|CompareSwap)/.test(text)) return ALL;
  const [, name, kind] = text.match(/^Inst\.Op Coding\.\w+ \(Op\.(\w+)(?: \w+\.(\w+))?/) ?? [];
  if (/^(Alu|AluTo|AluImm|Test|TestImm|Ucomis)$/.test(name)) return ALL;
  if (/^(Imul|ImulImm)$/.test(name)) return C | O;
  if (name === 'Wide') return /^(Mul|Imul)$/.test(kind) ? C | O : 0;
  if (name === 'Unary' && kind === 'Neg') return ALL;
  if (name === 'Unary' && /^(Inc|Dec)$/.test(kind)) return (ALL & ~C) | (before & C);
  if (name === 'Shift') {
    const by = Number(text.match(/(\d+)\)*$/)[1]) & (/Size\.S64/.test(text) ? 63 : 31);
    return by === 0 ? before : kind === 'Rol' ? (before & ~O) | C : ALL & ~O;
  }
  if (name === 'ShiftCl') return before & ~O;
  if (name === 'Bits') return kind === 'Popcnt' ? ALL : /^(Lzcnt|Tzcnt)$/.test(kind) ? C | Z : ALL & ~P;
  if (name === 'Three' && kind === 'Andn') return ALL & ~P;
  return name === 'Bit' ? C : before;
}
function definedFlags(run, numbers) {
  const byKey = new Map(run.nodes.map(n => [n.key, n])),
    known = new Map([[run.nodes[0].key, 0]]),
    todo = [run.nodes[0]];
  while (todo.length) {
    const n = todo.pop();
    if (n.x.exit) continue;
    const then = run.called.has(n.key) ? 0 : definedAfter(n.x.text, known.get(n.key));
    for (const key of n.next) {
      const all = (known.get(key) ?? ALL) & then;
      if (all === known.get(key)) continue;
      known.set(key, all);
      todo.push(byKey.get(key));
    }
  }
  return tree(
    [...known]
      .filter(([, flags]) => flags)
      .map(([key, flags]) => [numbers.get(key), bitsOf(flags)])
      .sort(byNumber),
  );
}

// ## A function's part of the certificate
function writePart(part, number, parts, size, tails) {
  const { run, depth } = part,
    span = Math.max(depth + part.high, depth + 8 + 8 * (part.stack.length && Math.max(...part.stack) + 1)),
    numbers = new Map(run.nodes.map((n, i) => [n.key, i])),
    suffix = number || '';

  const spelled = value => {
    if (!value) return 'secret';
    if (value.f !== undefined && depth + value.f >= 0 && depth + value.f <= span) return `(frame ${depth + value.f})`;
    if (value.c !== undefined) return `(code ${value.c + run.start})`;
    if (value.home) return 'home';
    if (value.n !== undefined) return `(number ${value.n})`;
    if (value.arg !== undefined) return value.by ? `(beyond ${value.arg} ${value.by})` : `(kept ${value.arg})`;
    return 'public';
  };
  // A register that still holds what register r had on entry.
  const first = r => (run.registers.has(r) ? `(kept ${r})` : `(saved ${r})`);
  // Slots go by address, so that what a function's callers have on the stack comes last and is the same for all of its nodes.
  // One of which more is known comes before a public one that contains it. What a store takes a part of is in parts.
  const slots = (s, cuts = []) => {
    const open = s.pub.flatMap(([a, b]) => {
      const at = [a, ...new Set(cuts.filter(c => a < c && c < b)), b];
      return at.slice(1).map((end, i) => [at[i], 1, at[i], end - at[i], 'public']);
    });
    const exact = [...s.ex.map(e => [e.at, spelled(e.value)]), ...s.sl.map(e => [e.at, first(e.r)])]
      .filter(([, value]) => value !== 'public')
      .map(([at, value]) => [open.find(([a, , , size]) => a <= at && at < a + size)?.[0] ?? at, 0, at, 8, value]);
    return [...exact, ...open]
      .sort((a, b) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2])
      .map(([, , at, size, value]) => `slot ${depth + at} ${size} ${value}`);
  };
  const state = (s, cuts) => {
    const values = s.g.map((value, r) => (s.k[r] === null ? spelled(value) : first(s.k[r]))),
      flags = s.xf ? `(is ${[...s.xf].map(d => d === '1').join(' ')})` : 'none';
    const halves = [s.v, s.h].map(half => tails.add(trimmed(half, false), 'Bool'));
    return `(known ${tails.add(trimmed(values, 'secret'), 'Value')} ${halves.join(' ')} ${s.fl} ${s.un} ${flags} ${tails.add(slots(s, cuts), 'Slot')})`;
  };
  const nodes = run.nodes.map((n, i) => {
    const callee = run.called.get(n.key),
      ahead = list(n.next.map(key => numbers.get(key)));
    if (callee) return [i, `(call ${parts.indexOf(callee)} ${n.pc} ${state(n.s, n.cuts)} ${ahead})`];
    return [i, `(node ${n.pc} ${state(n.s, n.cuts)} ${n.off ? 'off' : 'plain'} ${ahead})`];
  });

  const parameters = Array.from({ length: 16 }, (_, r) => (run.registers.has(r) ? 'public' : 'secret')),
    passed = Array.from({ length: part.stack.length && Math.max(...part.stack) + 1 }, (_, i) => part.stack.includes(i));
  const left = number
    ? `some (record {
    registers = ${list(part.left.g)};
    vectors = ${list(part.left.v)};
    highs = ${list(part.left.h)};
  })`
    : 'none';
  const text = `${number ? `-- ${part.name}\n` : ''}abbrev nodes${suffix} : Tree Node
nodes${suffix} = ${tree(nodes)}

abbrev part${suffix} : Part
part${suffix} = record {
  layout = record { depth = ${depth}; span = ${span}; size = ${size}; frozen = true; aligned = ${part.tilt !== undefined} };
  start = ${run.start};
  parameters = ${list(parameters)};
  arguments = ${list(passed)};
  nodes = nodes${suffix};
  entry = 0;
  left = ${left};
}
`;
  return { text, flags: definedFlags(run, numbers) };
}

// The bytes are in short pieces, each starting with an instruction, so that finding one doesn't take long.
// A function can have more than one name, and its bytes go in once.
export function piecesOf(functions, lines) {
  const bodies = [...new Map(functions.map(f => [f.address, f])).values()];
  const pieces = bodies.flatMap(f => {
    const starts = [...lines.keys()].filter(a => a >= f.address && a < f.address + f.size).sort((a, b) => a - b);
    if (!starts.length) return [];
    const cuts = [f.address];
    for (const a of starts) if (a - cuts.at(-1) >= 48) cuts.push(a);
    return cuts.map((a, i) => [a, list([...f.bytes.subarray(a - f.address, (cuts[i + 1] ?? f.address + f.size) - f.address)])]);
  });
  return pieces.sort(byNumber);
}

// ## The file
export function certificate(functions, { parts, extents }) {
  const size = Math.max(...functions.map(f => f.address + f.size)),
    tails = new Tails(),
    lines = new Map(),
    exits = new Map();
  for (const n of parts.flatMap(p => p.run.nodes))
    if (n.x.exit) exits.set(n.pc, n.x.fn);
    else lines.set(n.pc, `(line (${n.x.text}) ${n.pc + n.x.len})`);

  const written = parts.map((part, number) => writePart(part, number, parts, size, tails));
  const pieces = piecesOf(functions, lines);
  const extent = e => `record { register = ${e.register}; from = ${e.from}; to = ${e.to} }`;

  const code = `abbrev pub lines : Code
lines = ${tree([...lines].sort(byNumber))}

-- The ends of lists that more than one node has.
${tails.definitions()}

${written.map(p => tails.fill(p.text)).join('\n')}
-- Where the watch may end, other than by returning: ${[...exits.values()].join(', ') || 'nowhere'}.
abbrev pub certificate : Certificate
certificate = record {
  main = part;
  others = ${tree(parts.slice(1).map((_, i) => [i, 'part' + (i + 1)]))};
  exits = ${tree([...exits.keys()].map(a => [a, 'tt']).sort(byNumber))};
}

-- The bytes of each function that runs, as the compiled file has them, in pieces.
abbrev pub text : Text
text = ${tree(pieces)}
`;
  const labels = `-- The flags that are defined at each node, by part.
abbrev labels : Labels
labels = ${tree(written.map((p, i) => [i, p.flags]))}
`;
  const reach = `-- What each function writes through its parameters. The first has number 0.
abbrev pub reach : Reach
reach = ${tree(extents.map((l, i) => [i, list(l.map(extent))]).filter((_, i) => extents[i].length))}
`;

  let file = `-- ${parts[0].name}\n` + FRAME.replace(/^(--.*\n)+/, '');
  for (const [before, data] of [
    ['pub as_compiled :', code],
    ['pub no_open_flag :', labels],
    ['pub pointed :', reach],
  ])
    file = file.replace(before, () => `${data}\n${before}`);
  return file;
}
