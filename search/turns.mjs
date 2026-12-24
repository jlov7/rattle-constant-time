// Follows a function turn by turn, for code whose loops and lengths hang on numbers that the caller knows. Every call is followed
// into, and a place in the code has a node for each set of numbers that a run comes there with. That makes many nodes, so the
// certificate only has those where the ways of the code part or meet, and AnTT works out the rest (proof/src/Unroll.antt).
//
// It goes over the function three times. After each, it is known which registers and bytes are read again from each place on, and
// the next says nothing of the others. So ways that differ only in what nobody reads again meet, and there are fewer nodes.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { address, analyse, flags, PARAMETERS, RSP, sources, steady } from './analyse.mjs';
import { bitsOf, definedAfter, EVERY_FLAG, piecesOf, tree } from './certificate.mjs';

const TIMES = 3,
  NODES = 2e6,
  SECONDS = 300;
// What the stack pointer can leave when it is divided by 64, by the calling convention.
const TILTS = [8, 24, 40, 56];
const wide = e => e.size ?? 8,
  byNumber = (a, b) => a[0] - b[0];

// ## What is read again
//
// For each place, over all the ways that a run came there. A set of registers, flags and bytes of the stack is a number with a bit
// for each: 0 to 15 for the registers, 16 for the flags, and the bytes after that.
function readAgain(nodes) {
  const FLAGS = 1n << 16n,
    register = r => 1n << BigInt(r),
    ids = new Map();
  const byte = b => {
    if (!ids.has(b)) ids.set(b, ids.size + 17);
    return 1n << BigInt(ids.get(b));
  };
  const place = n => `${n.context.join(',')}@${n.pc}`,
    at = (n, mem) => address(n.s, mem, true)?.f;
  // The bytes of a load of which something is known.
  const loaded = (n, a, size) => {
    let set = 0n;
    if (a === undefined) return set;
    for (const [from, to] of [...n.s.ex.map(e => [e.at, e.at + wide(e)]), ...n.s.pub])
      for (let b = Math.max(a, from); b < Math.min(a + size, to); b++) set |= byte(b);
    return set;
  };
  const all = [...nodes.values()];
  const loads = all.map(({ x, ...n }) => {
    if (!x || x.exit) return 0n;
    if (x.flow === 'pop' || x.flow === 'ret') return loaded(n, n.s.g[RSP]?.f, 8);
    return (x.reads ?? []).filter(l => l.k === 'm').reduce((set, l) => set | loaded(n, at(n, l.mem), l.size), 0n);
  });
  // Those of some bytes that are loaded anywhere.
  const inside = (a, size) => {
    let set = 0n;
    if (a !== undefined) for (let b = a; b < a + size; b++) if (ids.has(b)) set |= 1n << BigInt(ids.get(b));
    return set;
  };
  const places = new Map(),
    placeOf = new Map(all.map(n => [n.key, place(n)]));
  all.forEach((n, i) => {
    const { x } = n,
      top = n.s.g[RSP]?.f;
    // What it always reads, what it reads if `to` is read again, and what it sets for certain.
    const e = { always: register(RSP), from: 0n, to: 0n, sets: 0n };
    if (x && !x.exit)
      switch (x.flow) {
        case 'push':
          Object.assign(e, { to: inside(top - 8, 8), from: register(x.reg), sets: inside(top - 8, 8) });
          break;
        case 'pop':
          Object.assign(e, { to: register(x.reg), from: loads[i], sets: register(x.reg) });
          break;
        case 'call':
          e.sets = inside(top - 8, 8);
          break;
        case 'ret':
          e.always |= loads[i];
          break;
        case 'jcc':
          e.always |= FLAGS;
          break;
        case 'learip':
          e.sets = register(x.reg);
          break;
        case undefined: {
          let from = loads[i],
            to = 0n;
          for (const l of [...x.reads, ...x.writes])
            if (l.mem) for (const r of [l.mem.base, l.mem.index]) if (r !== null) e.always |= register(r);
          for (const l of x.reads) if (l.k === 'g') from |= register(l.n);
          for (const l of x.writes) to |= l.k === 'g' ? register(l.n) : l.k === 'm' ? inside(at(n, l.mem), l.size) : 0n;
          const [use, then] = flags(x);
          if (use !== 'free') from |= FLAGS;
          e.sets = to;
          if (then !== 'keeps') to |= FLAGS;
          if (then === 'sets') e.sets |= FLAGS;
          if (steady(x, true)) Object.assign(e, { from, to });
          else e.always |= from;
        }
      }
    const key = placeOf.get(n.key);
    if (!places.has(key)) places.set(key, { ways: [], sets: e.sets, always: 0n, next: new Set(), back: new Set(), again: 0n });
    const p = places.get(key);
    p.always |= e.always;
    p.sets &= e.sets;
    if (e.to && !p.ways.some(w => w.to === e.to && w.from === e.from)) p.ways.push(e);
    for (const next of n.next) p.next.add(placeOf.get(next));
  });
  for (const [key, p] of places) for (const next of p.next) places.get(next).back.add(key);
  const todo = [...places.keys()],
    waiting = new Set(todo);
  while (todo.length) {
    const key = todo.pop(),
      p = places.get(key);
    waiting.delete(key);
    const out = [...p.next].reduce((set, next) => set | places.get(next).again, 0n);
    const again = p.ways.reduce((set, w) => (w.to & out ? set | w.from : set), (out & ~p.sets) | p.always);
    if (again === p.again) continue;
    p.again = again;
    for (const back of p.back)
      if (!waiting.has(back)) {
        waiting.add(back);
        todo.push(back);
      }
  }
  return (pc, context) => {
    const p = places.get(place({ pc, context }));
    return (
      p && {
        registers: Number(p.again & 0xffffn),
        flags: (p.again & FLAGS) !== 0n,
        bytes: (a, b) => (inside(a, b - a) & p.again) !== 0n,
      }
    );
  };
}

// ## The search

// `numbers` are what registers hold, `bytes` what is in memory, as [register, place, value], and `loops` the names of functions
// whose loops stay loops.
export function follow(functions, entry, { numbers, bytes, loops }) {
  const given = (register, by, size) => {
    let value = 0n;
    for (let i = size - 1; i >= 0; i--) {
      const known = bytes.find(b => b[0] === register && b[1] === by + i);
      if (!known) return null;
      value = value * 256n + BigInt(known[2]);
    }
    return value;
  };
  const options = {
    // The compiler keeps the end of the thread's stack in r15 and the distance to its own data in r14. Neither is a secret.
    registers: new Set([14, 15, ...numbers.keys(), ...bytes.map(b => b[0])]),
    stack: new Set(),
    released: new Set(),
    inline: new Set(),
    summary: () => ({ inline: true }),
    isCalled: false,
    exactly: true,
    unrolled: name => !loops.includes(name),
    numbers,
    given,
    limit: NODES,
  };
  const once = (tilt, dead) => {
    let nodes;
    const run = analyse(functions, entry, {
      ...options,
      tilt,
      dead,
      until: Date.now() + SECONDS * 1000,
      peek: all => (nodes = all),
    });
    return Object.assign(run, { map: nodes, tilt });
  };
  const sides = [];
  for (const tilt of TILTS) {
    let run;
    for (let time = 0, dead = null; time < TIMES; time++) {
      run = null; // A run is large, so the last one has to go first.
      run = once(tilt, dead);
      if (/too (large|long)/.test(run.error))
        return {
          why: `${run.error}. It may hang on a number that you didn't say, or have a loop that needs --keep-loops`,
          loads: [],
        };
      if (run.error) return { why: run.fn ? `${run.error} (${run.fn})` : run.error, loads: [] };
      if (run.leaks.length) {
        // Give up what the timing depends on, and start again.
        const found = sources(run, new Set());
        if (found.stack.size)
          return {
            why: 'its timing depends on a parameter on the stack, which a certificate of this kind has no words for',
            loads: [],
          };
        const more = [...found.registers].filter(r => PARAMETERS[r] && !options.registers.has(r));
        if (!more.length)
          return {
            why: 'its timing may depend on what is read from memory, or on what this search loses track of',
            loads: loadsOf(run, found),
          };
        more.forEach(r => options.registers.add(r));
        time = -1;
        dead = null;
        continue;
      }
      dead = readAgain(run.map);
    }
    const side = sideOf(run),
      why = side.astray ?? clash(side.wrote, bytes);
    if (why) return { why, loads: [] };
    sides.push(side);
  }
  // The certificates say of the same code that the proof goes over all of it.
  const code = new Set(sides.flatMap(side => [...side.lines.keys()]));
  if (sides.some(side => side.lines.size < code.size))
    return {
      why: 'which instructions it runs depends on how the stack is aligned, which certificates of this kind have no words for',
      loads: [],
    };
  return { entry, numbers, bytes, registers: options.registers, sides };
}

// A byte that is said to hold a number, and that the function writes over.
function clash(wrote, bytes) {
  const over = bytes.find(([r, place]) => wrote.has(r) && wrote.get(r)[0] <= place && place < wrote.get(r)[1]);
  return over && `it may write over the byte at ${PARAMETERS[over[0]]}+${over[1]}, so a certificate can't say what that holds`;
}

// A store that the theorem has no words for: through a pointer that isn't a parameter, below where one points, or above the
// function's own part of the stack.
function strays(n) {
  if (n.x.flow !== undefined || n.x.exit) return false;
  return n.x.writes.some(to => {
    if (to.k !== 'm') return false;
    const p = address(n.s, to.mem, true);
    return p?.f === undefined ? p?.arg === undefined || p.by < 0 || p.by >= 2 ** 63 : p.f + to.size > 8;
  });
}

// The loads that it depends on, for a person to read.
function loadsOf(run, found) {
  const loads = [...found.released, ...found.blind].map(key => {
    const n = run.map.get(key);
    if (!n) return null;
    const read = n.x.reads?.find(l => l.k === 'm'),
      p = read && address(n.s, read.mem, true);
    return { fn: n.x.fn, at: n.x.at, size: read?.size ?? 8, from: p?.arg === undefined ? null : `${PARAMETERS[p.arg]}+${p.by}` };
  });
  return [...new Map(loads.filter(Boolean).map(l => [`${l.fn}+${l.at} ${l.from}`, l])).values()];
}

// ## Stages

// A store over a part of a known number. The checker would forget all of it, so the number is cut in parts before.
function cutsAt(n) {
  if (n.x.flow !== undefined || n.x.exit) return [];
  return n.x.writes.flatMap(l => {
    const from = l.k === 'm' ? address(n.s, l.mem, true)?.f : undefined;
    if (from === undefined) return [];
    const to = from + l.size;
    const parts = n.s.ex.filter(
      e => e.value.n !== undefined && e.at < to && from < e.at + wide(e) && !(from <= e.at && e.at + wide(e) <= to),
    );
    return parts.flatMap(() => [from, to]);
  });
}

// All that the certificate for one way of the stack says.
function sideOf(run) {
  const start = [...run.map.keys()][0],
    map = new Map(),
    todo = [start];
  // Some nodes were left behind when more was forgotten on the way to them.
  while (todo.length) {
    const key = todo.pop();
    if (map.has(key)) continue;
    map.set(key, run.map.get(key));
    todo.push(...map.get(key).next);
  }
  let depth = -run.nodes.reduce((low, n) => Math.min(low, n.s.g[RSP]?.f ?? 0), run.needs.low);
  while (depth % 64 !== run.tilt) depth++;

  const back = new Map();
  for (const n of map.values()) for (const next of new Set(n.next)) back.set(next, (back.get(next) ?? 0) + 1);
  const starts = new Set([start]);
  for (const n of map.values()) for (const next of n.next) if (n.next.length > 1 || back.get(next) > 1) starts.add(next);
  for (const [key, n] of map) if (cutsAt(n).length) starts.add(key);
  const stages = [],
    names = new Map();
  let total = 0;
  for (const key of starts) {
    let last = map.get(key),
      count = 1;
    for (; last.next.length === 1 && !starts.has(last.next[0]); count++) last = map.get(last.next[0]);
    names.set(key, total);
    stages.push({ first: map.get(key), last, count });
    total += count;
  }
  if (total !== map.size) throw new Error(`the stages have ${total} nodes of ${map.size}`);
  const lines = new Map(),
    exits = new Map();
  for (const { pc, x } of map.values())
    if (x.exit) exits.set(pc, 'tt');
    else lines.set(pc, `(line (${x.text}) ${pc + x.len})`);
  const where = { depth, start: run.start };
  const said = stages.map(({ first, last, count }) => {
    const ahead = list(last.next.map(key => names.get(key)));
    return `stage ${count} ${first.pc} ${ahead}\n    ${stateOf(first.s, cutsAt(first), where)}`;
  });
  const stray = [...map.values()].find(strays),
    astray =
      stray &&
      `it writes through a pointer that isn't a parameter, or not at a place that is known (${stray.x.fn}+${stray.x.at})`;
  // A state gives all of the flags or none, and this search would go on from some of them.
  const open = stages.find(({ first }) => first.s.xf?.includes('-'))?.first,
    halfway = open && `it goes on from only some of the flags, which a certificate has no words for (${open.x.fn}+${open.x.at})`;
  return {
    ...where,
    astray: astray ?? halfway,
    tilt: run.tilt,
    total,
    lines,
    exits,
    stages: said,
    settled: settledAt(map),
    wrote: run.wrote,
  };
}

// ## The certificate

const list = items => (items.length ? `[ ${items.join(', ')} ]` : '[]');
const shortened = (items, none) => items.slice(0, items.findLastIndex(item => item !== none) + 1);

// What a node says, with the numbers in its slots cut where its store needs it.
function stateOf(s, cuts, { depth, start }) {
  const span = depth + 8;
  const say = v => {
    if (!v) return 'secret';
    if (v.f !== undefined) return depth + v.f >= 0 && depth + v.f <= span ? `frame ${depth + v.f}` : 'public';
    if (v.c !== undefined) return `code ${v.c + start}`;
    if (v.home) return 'home';
    if (v.n !== undefined) return `number ${v.n}`;
    return v.arg === undefined ? 'public' : v.off ? `beyond ${v.arg} ${v.by}` : `kept ${v.arg}`;
  };
  const known = s.ex.flatMap(e => {
    const end = e.at + wide(e);
    if (e.value.n === undefined) return [e];
    const at = [...new Set([e.at, ...cuts.filter(c => e.at < c && c < end), end])].sort((a, b) => a - b);
    return at.slice(1).map((to, i) => {
      const size = to - at[i];
      return {
        at: at[i],
        size,
        value: { n: String((BigInt(e.value.n) >> BigInt(8 * (at[i] - e.at))) & ((1n << BigInt(8 * size)) - 1n)) },
      };
    });
  });
  let same = s.pub;
  for (const e of known)
    same = same.flatMap(([a, b]) =>
      e.at >= b || e.at + wide(e) <= a
        ? [[a, b]]
        : [
            [a, e.at],
            [e.at + wide(e), b],
          ].filter(([x, y]) => x < y),
    );
  const slots = [...known.map(e => [e.at, wide(e), say(e.value)]), ...same.map(([a, b]) => [a, b - a, 'public'])]
    .sort(byNumber)
    .map(([at, size, value]) => `slot ${depth + at} ${size} ${value.includes(' ') ? `(${value})` : value}`);
  const exact = s.xf && !s.xf.includes('-') ? `(is ${[...s.xf].map(bit => bit === '1').join(' ')})` : 'none';
  const bits = l => list(shortened(l.map(String), 'false'));
  return `(known ${list(shortened(s.g.map(say), 'secret'))} ${bits(s.v)} ${bits(s.h)} ${!!s.fl} ${!!s.un} ${exact} ${list(slots)})`;
}

// Which flags are settled at each place in the code, whichever way a run came there.
function settledAt(map) {
  const code = new Map(),
    settled = new Map();
  for (const n of map.values()) {
    if (!code.has(n.pc)) code.set(n.pc, { x: n.x, next: new Set() });
    for (const next of n.next) code.get(n.pc).next.add(map.get(next).pc);
  }
  const [first] = code.keys(),
    todo = [first];
  settled.set(first, 0);
  while (todo.length) {
    const pc = todo.pop(),
      { x, next } = code.get(pc);
    if (x.exit) continue;
    const then = definedAfter(x.text, settled.get(pc));
    for (const to of next) {
      const both = (settled.get(to) ?? EVERY_FLAG) & then;
      if (both === settled.get(to)) continue;
      settled.set(to, both);
      todo.push(to);
    }
  }
  return settled;
}

const FRAME = readFileSync(join(import.meta.dirname, '../scripts/frame-numbers.antt'), 'utf8');
const define = (name, type, value, open = 'pub ') => `abbrev ${open}${name} : ${type}\n${name} = ${value}\n\n`;

// The texts of the four certificates. All have the code that any of the four ways goes over.
export function followed(functions, { entry, numbers, bytes, registers, sides }) {
  const lines = new Map(),
    exits = new Map(),
    settled = new Map();
  for (const side of sides) {
    for (const [pc, line] of side.lines) lines.set(pc, line);
    for (const [pc, exit] of side.exits) exits.set(pc, exit);
    for (const [pc, known] of side.settled) settled.set(pc, (settled.get(pc) ?? EVERY_FLAG) & known);
  }
  const given = [...bytes].sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const ranges = [];
  for (const [register, place] of given) {
    const last = ranges.at(-1);
    if (last?.[0] === register && last[2] === place) last[2]++;
    else ranges.push([register, place, place + 1]);
  }
  const extents = l =>
    l.length ? `(fork 0 ${list(l.map(([r, a, b]) => `record { register = ${r}; from = ${a}; to = ${b} }`))} leaf leaf)` : 'leaf';
  const size = Math.max(...functions.map(f => f.address + f.size));
  const parameters = Array.from({ length: 16 }, (_, r) =>
    numbers.has(r) ? `number ${numbers.get(r)}` : registers.has(r) ? 'public' : 'secret',
  );

  return sides.map(side => {
    const { tilt, depth, start, stages } = side,
      written = extents([...side.wrote].sort(byNumber).map(([r, [a, b]]) => [r, a, b]));
    let file = `-- ${entry.name}, for calls where the stack pointer leaves ${tilt} when divided by 64\n\n${FRAME.replace(/^(--.*\n)+\n?/, '')}`;
    for (const [before, data] of [
      [
        'pub as_compiled :',
        define('lines', 'Code', tree([...lines].sort(byNumber))) + define('text', 'Text', tree(piecesOf(functions, lines))),
      ],
      [
        '-- The steps of the run',
        define(
          'given',
          'List Given',
          list(given.map(([r, place, is]) => `record { through = ${r}; place = ${place}; is = ${is} }`)),
        ) +
          define('reach', 'Reach', written) +
          define('told', 'Reach', extents(ranges)) +
          define('apart', 'Reach', written) +
          define(
            'layout',
            'Layout',
            `record { depth = ${depth}; span = ${depth + 8}; size = ${size}; frozen = false; aligned = true }`,
          ) +
          define('stages', 'List Stage', `${stages.join(' ∷\n  ')} ∷ []`, '') +
          define(
            'seen',
            'Tree Seen',
            tree(
              [...settled]
                .filter(([, known]) => known)
                .sort(byNumber)
                .map(([pc, known]) => [pc, bitsOf(known)]),
            ),
          ),
      ],
      [
        'abbrev settled :',
        `abbrev part : Part
part = record {
  layout = layout;
  start = ${start};
  parameters = [ ${parameters.join(', ')} ];
  arguments = [];
  nodes = run;
  entry = 0;
  left = none;
}

abbrev pub certificate : Certificate
certificate = record {
  main = part;
  others = leaf;
  exits = ${tree([...exits].sort(byNumber))};
}

`,
      ],
    ])
      file = file.replace(before, () => data + before);
    return file;
  });
}
