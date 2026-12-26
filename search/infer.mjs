// Which parameters have to be the same in both calls for a function to be constant-time, and what each function that it
// calls needs and leaves. Nothing rests on the answer. It goes into a certificate, so the theorem says exactly what was
// found here.
import { analyse, address, sources, PARAMETERS, RSP } from './analyse.mjs';

const NODES = 250000,
  SECONDS = 40; // for each way of searching
// Registers that parameters don't come in.
const OTHERS = { 0: 'rax', 3: 'rbx', 4: 'rsp', 5: 'rbp', 10: 'r10', 12: 'r12', 13: 'r13' };

// The options of `analyse` for one function that need the least to be the same, and the run with them.
function settle(functions, f, { small, summary, isCalled, asked, tilt, until }) {
  // The compiler keeps the end of the thread's stack in r15 and the distance to its own data in r14. Neither is a secret.
  const options = { registers: new Set([14, 15]), stack: new Set(), released: new Set(), inline: new Set() };
  Object.assign(options, { small, summary, isCalled, asked, tilt, until, limit: NODES });
  const lost = new Set(),
    walked = new Set();
  for (;;) {
    const followed = options.inline.size,
      run = analyse(functions, f, options);
    if (run.error) return run;
    if (options.inline.size > followed) continue;
    if (!run.leaks.length) return { run, options };
    if (Date.now() > until) return { error: 'it takes too long' };

    const found = sources(run, lost);
    // A contract doesn't say what a function leaves in its caller's part of the stack. If that matters, a small one is
    // followed from the call instead.
    const near = [...found.through].filter(key => run.called.get(key).size <= small && !options.inline.has(key));
    if (near.length) {
      near.forEach(key => options.inline.add(key));
      continue;
    }
    const odd = [...found.registers].find(r => !PARAMETERS[r]);
    if (odd !== undefined) return { error: `it depends on ${OTHERS[odd] ?? 'a vector register or a flag'} as it was on entry` };

    let more = false;
    const add = (set, item) => {
      if (set.has(item)) return;
      set.add(item);
      more = true;
    };
    found.registers.forEach(r => add(options.registers, r));
    found.stack.forEach(i => add(options.stack, i));
    found.released.forEach(key => add(options.released, key));
    // Loads from the stack that went through what was stored there, and are still not known.
    for (const key of found.walked)
      if (walked.has(key)) add(lost, key);
      else walked.add(key);
    if (found.results.size) return { ask: [...found.results].map(([key, place]) => [run.called.get(key).address, place]) };
    if (!more && !found.walked.size) found.blind.forEach(key => add(options.released, key));
    if (!more && !found.walked.size) return { error: "it isn't clear what its timing depends on" };
  }
}

// The same run with no more said than is needed later, so that the certificate is small.
function trim(functions, f, options, run) {
  const much = ({ needs }) => needs.ex.size + needs.sl.size + needs.bytes.reduce((sum, [a, b]) => sum + b - a, 0);
  for (;;) {
    const next = analyse(functions, f, { ...options, small: 0, keep: run.needs });
    if (next.error || next.leaks.length) return run;
    const less = much(next) < much(run);
    run = next;
    if (!less) return run;
  }
}

// How far below the stack pointer on entry a function's part of the stack goes, and more if it has to end at a multiple of 64.
function depthOf({ needs: { low, tilt }, nodes }) {
  let depth = -nodes.reduce((lowest, n) => Math.min(lowest, n.s.g[RSP]?.f ?? 0), low);
  if (tilt !== undefined) while (depth % 64 !== tilt) depth++;
  return depth;
}

// The loads that have to read the same in both calls, for a person to read.
const describe = ({ run, options }) =>
  run.nodes
    .filter(n => options.released.has(n.key))
    .map(n => {
      const { mem, size } = n.x.reads.find(read => read.k === 'm'),
        base = address(n.s, { ...mem, index: null });
      const from =
        base?.arg !== undefined ? `${PARAMETERS[base.arg]}+${base.by}${mem.index === null ? '' : ' and an index'}` : null;
      return { fn: n.x.fn, at: n.x.at, size, from, register: base?.arg };
    });

// ## A function with all that it calls, each looked at once
//
// Gives { parts } with a contract for each: what its caller has to know, and what is the same when it returns. The function
// itself comes first. One that rounds its stack pointer has a contract for each way that the stack can lie.
function whole(functions, entry, { tilt, until, small = 0, apart = true }) {
  const wanted = new Map(); // the results that have to be the same, by function
  for (let round = 0; round < 200; round++) {
    const memo = new Map(),
      busy = new Set(),
      parts = [];
    let ask = null;
    const recall = (f, tilt) => memo.get(f.address) ?? memo.get(f.address + ':' + tilt);

    const look = (f, tilt) => {
      const isCalled = f !== entry;
      if (isCalled && !apart) return { inline: true };
      if (ask) return { error: 'again' };
      const known = recall(f, tilt);
      if (known) return known;
      if (busy.has(f.address)) return { error: 'it calls itself', fn: f.name };
      busy.add(f.address);
      const settled = settle(functions, f, { small, summary: look, isCalled, asked: wanted.get(f.address), tilt, until });
      busy.delete(f.address);
      ask ??= settled.ask;
      if (ask) return { error: 'again' };

      const contract = settled.error ? { fn: f.name, ...settled } : write(f, tilt, isCalled, settled);
      memo.set(contract.tilt === undefined ? f.address : f.address + ':' + tilt, contract);
      return contract;
    };
    const write = (f, tilt, isCalled, { run: first, options }) => {
      // One that never returns, or doesn't put registers back, is followed from its caller.
      if (isCalled && (!first.left || first.clobbers)) return { inline: true };
      const summary = (g, tilt) => (apart ? (recall(g, tilt) ?? { error: 'it was not looked at' }) : { inline: true });
      const plain = analyse(functions, f, { ...options, small: 0, summary });
      if (plain.error || plain.leaks.length) return { error: plain.error ?? 'its certificate leaks', fn: f.name };
      const run = trim(functions, f, { ...options, summary }, plain),
        loads = describe({ run: first, options });
      // The parameters through which it reads what has to be the same.
      const rests = new Set(loads.map(l => l.register).filter(r => r !== undefined));
      for (const [key, callee] of first.called) {
        const { g } = first.nodes.find(n => n.key === key).s;
        for (const r of callee.rests) if (g[r]?.arg !== undefined) rests.add(g[r].arg);
      }
      const contract = { address: f.address, name: f.name, depth: depthOf(run), high: run.needs.high, tilt: run.needs.tilt };
      const registers = [...options.registers].filter(r => PARAMETERS[r]);
      Object.assign(contract, { registers, stack: [...options.stack].sort((a, b) => a - b), left: run.left });
      Object.assign(contract, { wrote: first.wrote, size: run.nodes.length, rests: [...rests], loads, run });
      parts.push(contract);
      return contract;
    };

    const contract = look(entry, tilt);
    if (!ask) {
      if (contract.error) return contract;
      const used = new Set();
      const use = part => {
        if (used.has(part)) return;
        used.add(part);
        part.run.called.forEach(use);
      };
      use(contract);
      return { parts: [contract, ...parts.filter(p => p !== contract && used.has(p))] };
    }
    // Two calls to one function may ask for the same result, so all are looked up before any is added.
    const again = ask.find(([at, place]) => wanted.get(at)?.has(place));
    if (again) return { error: 'its timing depends on what a call returns', fn: functions.find(f => f.address === again[0]).name };
    for (const [at, place] of ask) {
      if (!wanted.has(at)) wanted.set(at, new Set());
      wanted.get(at).add(place);
    }
  }
  return { error: 'it takes too long' };
}

// ## What each function writes through its parameters
//
// Gives, for each part, [{ register, from, to }]. The theorem leaves it to the caller that these bytes are off the function's
// own part of the stack, so a store through any other pointer can't be allowed. Throws a `Refusal` at one.
class Refusal extends Error {}
function extents(parts) {
  const known = new Map();
  // The parameter that a register holds, and how far above it.
  const held = (s, r) => {
    const value = r === null ? null : s.g[r];
    if (!value) return null;
    if (s.k[r] !== null && PARAMETERS[s.k[r]]) return [s.k[r], 0];
    return value.arg === undefined ? null : [value.arg, value.by];
  };
  const of = part => {
    if (known.has(part)) return known.get(part);
    const written = new Map();
    known.set(part, written);
    const add = (n, s, r, from, to) => {
      const [register, by] = held(s, r) ?? [];
      if (register === undefined || from < 0)
        throw new Refusal(
          `it writes through a pointer that isn't a parameter, or not at a fixed distance from it (${n.x.fn}+${n.x.at})`,
        );
      const [a, b] = written.get(register) ?? [Infinity, -Infinity];
      written.set(register, [Math.min(a, by + from), Math.max(b, by + to)]);
    };
    for (const n of part.run.nodes) {
      if (n.x.exit) continue;
      if (n.off)
        for (const { mem, size } of n.x.writes.filter(to => to.k === 'm'))
          add(n, n.s, mem.index === null ? mem.base : null, Number(mem.disp), Number(mem.disp) + size);
      const callee = part.run.called.get(n.key);
      if (callee) for (const [r, [a, b]] of of(callee)) if (n.s.g[r]?.f === undefined) add(n, n.s, r, a, b);
    }
    return written;
  };
  return parts.map(part => [...of(part)].sort((a, b) => a[0] - b[0]).map(([register, [from, to]]) => ({ register, from, to })));
}

// ## The search
//
// Looking at each function once is quick. Following small ones from where they are called says more about each, and
// following all says the most. So these are tried in turn, until one gives an answer that the theorem has room for.
//
// Gives { parts, extents }, or { why, loads } with what stood in the way the first time that this got furthest.
export function search(functions, entry, tilt = 8) {
  let best = null;
  for (const way of [{}, { small: 10000 }, { apart: false }]) {
    const found = whole(functions, entry, { ...way, tilt, until: Date.now() + SECONDS * 1000 });
    if (!found.parts) {
      best ??= {
        why: `${found.error}${found.fn ? ` (${found.fn}${found.at === undefined ? '' : '+' + found.at})` : ''}`,
        loads: [],
      };
      continue;
    }
    const loads = found.parts.flatMap(p => p.loads);
    if (loads.length) {
      if (!best?.loads.length || loads.length < best.loads.length)
        best = { why: 'its timing may depend on what these instructions read from memory', loads };
      continue;
    }
    try {
      return { parts: found.parts, extents: extents(found.parts) };
    } catch (e) {
      if (!(e instanceof Refusal)) throw e;
      if (!best?.loads.length) best = { why: e.message, loads: [] };
    }
  }
  return best;
}
