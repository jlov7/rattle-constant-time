// What two calls of a compiled function have in common at each instruction, when some of what they start with is the same.
//
// This goes round until nothing changes. Nothing rests on it: what it finds goes into a certificate, which the checker in
// proof/src/Checker.antt goes over, and a wrong one is refused.
//
// A state has what is the same in both calls just before an instruction:
//   g        the sixteen registers. Each holds null (may differ: "secret"), or something that is the same: {} (no more is known),
//            {f: k} the stack pointer on entry + k, {c: k} the function's first address + k, {n: 'k'} the number k,
//            {home: true} the address that the function returns to, or {arg: r, by: k} what register r had on entry + k
//   k, sl    which registers, and which places on the stack ({at, r}), still hold what register r had on entry
//   v, h     whether the lower and upper halves of each vector register are the same
//   fl, un   whether the flags are, and whether all but the carry are
//   xf       the five flags as digits (cf pf zf sf of), where they are known
//   pub, ex  the bytes of the stack that are the same, as [from, to], and the places ({at, value}, or {at, size, value} if not of eight bytes) of which more is known
// These are the values of proof/src/Known.antt. Places on the stack count from the stack pointer on entry.
import { decode } from './decode.mjs';

// Registers that a function puts back before it returns, and those that parameters come in (r11: where a large result goes).
export const SAVED = [3, 5, 12, 13, 14, 15];
export const PARAMETERS = { 7: 'rdi', 6: 'rsi', 2: 'rdx', 1: 'rcx', 8: 'r8', 9: 'r9', 11: 'r11' };
export const RSP = 4;

// Where a program gives up. What happens there isn't followed.
export const EXITS = /^_(overflow|panic|report)$|^core::panicking::/;

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const join = (a, b) => (!a || !b ? null : same(a, b) ? a : {});
const wide = e => e.size ?? 8;
const piece = (n, from, size) => cut(BigInt(n) >> BigInt(8 * from), 8 * size);
// What is still known of a place after a store to [a, b). Of a number, the bytes that it misses.
export const missed = (e, a, b) => {
  const end = e.at + wide(e);
  if (end <= a || e.at >= b) return [e];
  if (e.value.n === undefined) return [];
  const of = (from, to) =>
    from < to ? [{ at: from, size: to - from, value: { n: String(piece(e.value.n, from - e.at, to - from)) } }] : [];
  return [...of(e.at, a), ...of(b, end)];
};
// The same place in parts: what such a store misses, and what it goes over.
export const split = (e, [a, b] = []) => {
  const from = Math.max(e.at, a),
    to = Math.min(e.at + wide(e), b);
  if (e.value.n === undefined || !(from < to) || (from === e.at && to === e.at + wide(e))) return [e];
  return [...missed(e, a, b), { at: from, size: to - from, value: { n: String(piece(e.value.n, from - e.at, to - from)) } }];
};
const named = value => value && Object.keys(value).length > 0;
const moved = (value, by) => {
  if (value.f !== undefined) return { f: value.f + by };
  // The checker loses track of a parameter that moves back, even to a place above where it was.
  if (value.arg !== undefined && by >= 0) return { arg: value.arg, by: value.by + by, off: true };
  if (value.n !== undefined) return { n: String(cut(BigInt(value.n) + BigInt(by), 64)) };
  return {};
};

// The address that an operand stands for. Null if it is secret.
export function address(state, mem, exactly = false) {
  const base = mem.base === null ? null : state.g[mem.base],
    index = mem.index === null ? null : state.g[mem.index];
  if (mem.base !== null && !base) return null;
  if (mem.index !== null && !index) return null;
  const disp = BigInt(mem.disp);
  if (index === null) return base === null ? { n: String(BigInt.asUintN(64, disp)) } : moved(base, Number(disp));
  if (!exactly || index.n === undefined) return {};
  const more = BigInt(index.n) * BigInt(mem.scale ?? 1) + disp;
  if (base === null) return { n: String(BigInt.asUintN(64, more)) };
  // Such an index may stand for a negative one, so the sum wraps around.
  if (base.f !== undefined) return { f: Number(BigInt.asIntN(64, BigInt(base.f) + more)) };
  if (base.arg !== undefined) return { arg: base.arg, by: Number(BigInt.asUintN(64, BigInt(base.by) + more)), off: true };
  return base.n === undefined ? {} : { n: String(BigInt.asUintN(64, BigInt(base.n) + more)) };
}

const within = (list, a, b) => list.some(([x, y]) => x <= a && b <= y);
const without = (list, a, b) =>
  list
    .flatMap(([x, y]) => [
      [x, Math.min(y, a)],
      [Math.max(x, b), y],
    ])
    .filter(([x, y]) => x < y);
const plus = (list, a, b) => {
  const apart = list.filter(([x, y]) => y < a || x > b),
    touching = list.filter(([x, y]) => y >= a && x <= b);
  const joined = [Math.min(a, ...touching.map(([x]) => x)), Math.max(b, ...touching.map(([, y]) => y))];
  return [...apart, joined].sort((p, q) => p[0] - q[0]);
};
const common = (l, m) => l.flatMap(([a, b]) => m.map(([x, y]) => [Math.max(a, x), Math.min(b, y)])).filter(([x, y]) => x < y);

// ## Instructions

// Whether the time of an instruction is taken not to depend on its operands: `listed` in proof/src/Steady.antt, or `bitwise` in
// proof/src/Bitwise.antt.
export function steady(x, bitwise = false) {
  const t = x.text;
  if (x.divides || x.float || x.sync) return false;
  if (!bitwise && /PackedOp\.(Orps|Andps|Andnps)\b/.test(t)) return false;
  if (/ThreeOp\.(Pdep|Pext|Sarx)/.test(t)) return false;
  if (/^Inst\.Op Coding\.\w+ \(Op\.(Bits|Fma|MixLanes) /.test(t)) return false;
  if (/Long\.(Mix|WidenFloats)/.test(t) || /Signs Width\.W(32|64)/.test(t)) return false;
  return !/LaneOp\.(MinSigned|MaxSigned) Width\.W32/.test(t);
}

// Whether what is written depends on the flags, and what happens to them.
export function flags(x) {
  const t = x.text;
  if (x.sync) return ['free', x.sync === 'Swap' ? 'keeps' : 'sets'];
  switch (x.name) {
    case 'Set':
    case 'Cmov':
      return ['uses', 'keeps'];
    case 'Alu':
    case 'AluTo':
    case 'AluImm':
      return [/AluOp\.(Adc|Sbb)/.test(t) ? 'uses' : 'free', 'sets'];
    case 'Unary':
      return ['free', /Not|Swap/.test(t) ? 'keeps' : /Neg/.test(t) ? 'sets' : 'mixes'];
    case 'Shift': {
      const by = Number(t.match(/(\d+)\)*$/)[1]) % (/Size\.S64/.test(t) ? 64 : 32);
      return ['free', by && !/ShiftOp\.Rol/.test(t) ? 'sets' : 'mixes'];
    }
    case 'ShiftCl':
      return ['free', 'mixes'];
    case 'Test':
    case 'TestImm':
    case 'Imul':
    case 'ImulImm':
    case 'Wide':
    case 'Bits':
    case 'Bit':
    case 'Ucomis':
      return ['free', 'sets'];
    case 'Three':
      return ['free', /Andn/.test(t) ? 'sets' : 'keeps'];
    default:
      return ['free', 'keeps'];
  }
}

// Whether it sets a register to zero, by `xor` with itself.
const zeroes = x => {
  const [one, other] = x.reads;
  if (/^Inst\.Op Coding\.\w+ \(Op\.Alu AluOp\.Xor Width\.W(32|64) \(r \d+\) \(Rm\.Reg /.test(x.text)) return one.n === other.n;
  if (!/^Inst\.Op Coding\.\w+ \(Op\.(Vector|Long \(Long\.Vector) \(Whole\.Packed PackedOp\.Xorps\)/.test(x.text)) return false;
  return other.k !== 'm' && one.n === other.n;
};

// What an operation gives on known numbers, and the flags after it. The checker computes this with Rattle's own model.
const WIDTH = { S8: 8, S16: 16, W8: 8, W16: 16, S32: 32, S64: 64, W32: 32, W64: 64, I8: 8, I16: 16, I32: 32, I64: 64 };
const cut = (value, width) => BigInt.asUintN(width, value);
// What a place that held `old` holds after such a write: under 32 bits the rest of a register stays.
const put = (old, result, width) => (width < 32 ? ((old >> BigInt(width)) << BigInt(width)) | result : result);
function counted(x, values, before, exactly) {
  const t = x.text,
    name = x.name;
  if (name === 'Const') return { n: cut(BigInt(t.match(/ (\d+)\)*$/)[1]), 64) };
  if (
    !(
      exactly
        ? /^(Mov|Movzx|Store|Alu|AluImm|Test|TestImm|Shift|Unary|Lea|StoreImm|AluTo)$/
        : /^(Mov|Movzx|Store|Alu|AluImm|Test|TestImm)$/
    ).test(name) ||
    /AluOp\.(Adc|Sbb)/.test(t) ||
    (!exactly && /(Size|Width)\.[SW](8|16)\b|Imm\.I(8|16)\b/.test(t))
  )
    return {};
  if (values.some(v => v?.n === undefined)) return {};
  const v = values.map(v => BigInt(v.n));
  if (name === 'Movzx') return { n: cut(v[0], Number(t.match(/Narrow\.N(\d+)/)[1])) };
  const written = t.match(/Imm\.I(\d+) \(?(?:(pos|negsuc) )?(\d+)/),
    constant = written && (written[2] === 'negsuc' ? -BigInt(written[3]) - 1n : BigInt(written[3]));
  const width = WIDTH[written && name !== 'Mov' ? 'I' + written[1] : t.match(/(?:Size|Width)\.([SW]\d+)/)?.[1]];
  if (!width) return {};
  if (name === 'Mov' || name === 'Store' || name === 'Lea') return { n: cut(v[0], width) };
  if (name === 'StoreImm') return { n: cut(constant, width) };
  const flagsOf = (carry, result, over) => {
    const ones = [...(result & 255n).toString(2)].filter(d => d === '1').length;
    return [carry, ones % 2 ? 0 : 1, result === 0n ? 1 : 0, (result >> BigInt(width - 1)) & 1n, over].join('');
  };
  if (name === 'Shift') {
    const [, kind, by] = t.match(/ShiftOp\.(\w+) .* (\d+)\)*$/) ?? [],
      n = BigInt(Number(by) % width),
      left = BigInt(width) - n,
      low = cut(v[0], width);
    if (!n) return { n: low, flags: before };
    const result = cut(kind === 'Shl' ? low << n : kind === 'Rol' ? (low << n) | (low >> left) : low >> n, width);
    const carry = kind === 'Rol' ? result & 1n : (low >> (kind === 'Shl' ? left : n - 1n)) & 1n,
      top = v => (v >> BigInt(width - 1)) & 1n,
      over = n === 1n ? top(low) ^ top(result) : '-';
    // A rotation leaves the other flags.
    return { n: result, flags: kind === 'Rol' ? before && `${carry}${before.slice(1, 4)}${over}` : flagsOf(carry, result, over) };
  }
  if (name === 'Unary') {
    const kind = t.match(/UnaryOp\.(\w+)/)[1],
      up = kind === 'Inc';
    if (!/Inc|Dec|Neg/.test(kind)) return {};
    const low = cut(v[0], width),
      half = 1n << BigInt(width - 1),
      result = cut(kind === 'Neg' ? -low : up ? low + 1n : low - 1n, width),
      over = up ? result === half : low === half;
    if (kind === 'Neg') return { n: put(v[0], result, width), flags: flagsOf(low ? 1 : 0, result, over ? 1 : 0) };
    return { n: put(v[0], result, width), flags: before ? flagsOf(before[0], result, over ? 1 : 0) : undefined };
  }

  const op = name.startsWith('Test') ? 'And' : t.match(/AluOp\.(\w+)/)[1],
    adds = op === 'Add',
    subtracts = op === 'Sub' || op === 'Cmp',
    a = cut(v[0], width),
    b = cut(written ? constant : v[1], width);
  const result = cut(adds ? a + b : subtracts ? a - b : op === 'And' ? a & b : op === 'Or' ? a | b : a ^ b, width);
  const top = v => (v >> BigInt(width - 1)) & 1n,
    ones = [...(result & 255n).toString(2)].filter(d => d === '1').length;
  const carry = adds ? (a + b) >> BigInt(width) : subtracts && a < b ? 1n : 0n,
    over = (adds ? top(a) === top(b) : subtracts && top(a) !== top(b)) && top(result) !== top(a);
  return {
    n: name.startsWith('Test') || op === 'Cmp' ? undefined : put(v[0], result, width),
    flags: [carry, ones % 2 ? 0 : 1, result === 0n ? 1 : 0, top(result), over ? 1 : 0].join(''),
  };
}
// Which of the five flags a condition looks at. After a shift the overflow flag is open ('-').
const LOOKS = {
  O: [4],
  B: [0],
  E: [2],
  Be: [0, 2],
  S: [3],
  P: [1],
  L: [3, 4],
  Le: [2, 3, 4],
  No: [4],
  Ae: [0],
  Ne: [2],
  A: [0, 2],
  Ns: [3],
  Np: [1],
  Ge: [3, 4],
  G: [2, 3, 4],
};
const HOLDS = {
  O: ([, , , , o]) => o === '1',
  B: ([c]) => c === '1',
  E: ([, , z]) => z === '1',
  Be: ([c, , z]) => c === '1' || z === '1',
  S: ([, , , s]) => s === '1',
  P: ([, p]) => p === '1',
  L: ([, , , s, o]) => s !== o,
  Le: ([, , z, s, o]) => z === '1' || s !== o,
};
// What AnTT can't work out on known numbers, as a certificate doesn't let it look up how: `not`, `sar`, and with a known carry `adc`
// and `sbb`.
const stuck = (x, values, before) =>
  (/UnaryOp\.Not|ShiftOp\.Sar/.test(x.text) || (/AluOp\.(Adc|Sbb)/.test(x.text) && /[01]/.test(before?.[0]))) &&
  values.every(v => v?.n !== undefined);
// More that can be known where a function is followed exactly.
function exact(x, values, before, tilt) {
  const t = x.text;
  // Where a place on the stack lies in its 32 bytes, as the stack pointer's own place in 64 is known.
  if (x.name === 'AluImm' && /AluOp\.And .*Imm\.I32 31\)/.test(t) && values[0]?.f !== undefined)
    return { n: BigInt((((tilt + values[0].f) % 32) + 32) % 32) };
  if (x.name === 'Cmov') {
    const cc = t.match(/Cond\.(\w+)/)[1];
    if (!before || !LOOKS[cc].every(i => before[i] !== '-') || values.some(v => v?.n === undefined)) return null;
    const v = BigInt(values[HOLDS[cc](before) ? 1 : 0].n);
    return { n: /Size\.S32/.test(t) ? cut(v, 32) : v };
  }
  // Two places on the stack. The checker has no such rule for places by the same parameter.
  if (x.name === 'Alu' && /AluOp\.Sub Width\.W64/.test(t) && values[0] && values[1]) {
    const [p, q] = values;
    if (p.f !== undefined && q.f !== undefined) return { n: cut(BigInt(p.f - q.f), 64) };
  }
  if (values.some(v => v?.n === undefined)) return null;
  const v = values.map(v => BigInt(v.n)),
    width = WIDTH[t.match(/(?:Size|Width)\.([SW]\d+)/)?.[1]];
  if (x.name === 'Imul' || x.name === 'ImulImm') {
    const [, sign, digits] = t.match(/\((pos|negsuc) (\d+)\)\)*$/) ?? [],
      by = x.name === 'Imul' ? v[1] : sign === 'pos' ? BigInt(digits) : -BigInt(digits) - 1n;
    const whole = BigInt.asIntN(width, v[0]) * BigInt.asIntN(width, by),
      over = whole === BigInt.asIntN(width, whole) ? 0 : 1;
    return { n: cut(whole, width), flags: `${over}---${over}` };
  }
  if (x.name === 'Three' && /Shlx|Shrx/.test(t)) {
    const k = v[1] & BigInt(width - 1),
      a = cut(v[0], width);
    return { n: /Shlx/.test(t) ? cut(a << k, width) : a >> k };
  }
  return null;
}
for (const [is, not] of Object.entries({ O: 'No', B: 'Ae', E: 'Ne', Be: 'A', S: 'Ns', P: 'Np', L: 'Ge', Le: 'G' }))
  HOLDS[not] = flags => !HOLDS[is](flags);

// ## The analysis
//
// Options:
//   registers, stack   the parameters that are taken to be the same, by register and by number on the stack
//   released           loads that are taken to read the same, by node
//   summary            what is known of a function that is called: (function, tilt) => contract, or {inline: true}, or {error}
//   isCalled, asked    whether this is itself a function that is called, and which results its callers need to be the same
//   inline, small      calls to follow into, by node, and the size up to which one is added when following says more
//   tilt               what the stack pointer leaves on entry when divided by 64, for a function that rounds it
//   exactly            whether loops are followed turn by turn, for turns.mjs. The rest are only for that:
//   unrolled           whether this is so for a function, by name. In others a loop stays a loop
//   numbers, given     what registers hold, and what a load through a parameter reads: (register, place, size) => number or null
//   dead               what is read again from a place on, by an earlier run. What isn't is forgotten
//   peek               is given the nodes, by key
//   keep               the `needs` of an earlier run. What isn't in them isn't said, which makes a smaller certificate.
export function analyse(
  functions,
  entry,
  {
    registers,
    stack,
    released,
    summary,
    isCalled,
    asked = new Set(),
    inline,
    exactly = false,
    unrolled = () => false,
    small = 0,
    tilt = 8,
    limit,
    until,
    keep = null,
    numbers = new Map(),
    given = null,
    peek = null,
    dead = null,
  },
) {
  const start = entry.address,
    nodes = new Map(), // by the calls that are under way and the address
    todo = [],
    leaks = new Map(),
    called = new Map(), // the contract that is used at a node
    wrote = new Map(), // what the function writes through each parameter, as [from, to]
    needs = { low: 0, high: 8, bytes: [], ex: new Set(), sl: new Set() };
  let left = null, // what is the same on return
    clobbers = false;

  const containing = pc => functions.find(f => pc >= f.address && pc < f.address + f.size),
    decoded = new Map();
  const instruction = pc => {
    if (!decoded.has(pc)) {
      const f = containing(pc);
      let x = null;
      if (f?.address === pc && EXITS.test(f.name)) x = { exit: true };
      else if (f)
        try {
          x = decode(f.bytes, pc - f.address);
        } catch (e) {
          if (!e.unknown) throw e;
          x = { error: e.message };
        }
      if (x?.flow === 'system') x = { error: 'a system call' };
      decoded.set(pc, x && { ...x, pc, fn: f.name, at: pc - f.address });
    }
    return decoded.get(pc);
  };
  const writes = (register, a, b) => {
    const [from, to] = wrote.get(register) ?? [a, b];
    wrote.set(register, [Math.min(from, a), Math.max(to, b)]);
  };

  const written = new Map();
  const writtenBy = pc => {
    const f = functions.find(f => pc >= f.address && pc < f.address + f.size);
    if (!written.has(f)) {
      const set = new Set();
      for (let i = 0; i < f.size;) {
        const x = instruction(f.address + i);
        if (!x?.len) break;
        for (const to of x.writes ?? []) if (to.k === 'g' && !SAVED.includes(to.n)) set.add(to.n);
        i += x.len;
      }
      written.set(f, set);
    }
    return written.get(f);
  };

  // A state that a node can be reached in. What is known there is what all of them have in common.
  const visit = (pc, context, s) => {
    if (dead) {
      const live = dead(pc, context);
      if (live !== undefined) {
        const is = r => (live.registers >> r) & 1;
        s = { ...s, g: s.g.map((v, r) => (is(r) ? v : null)), k: s.k.map((v, r) => (is(r) ? v : null)) };
        if (live.bytes)
          s = { ...s, ex: s.ex.filter(e => live.bytes(e.at, e.at + wide(e))), sl: s.sl.filter(e => live.bytes(e.at, e.at + 8)) };
        if (live.flags === false) s = { ...s, xf: null, fl: false, un: false };
      }
    }
    // In a function that is unrolled, a place in the code has a node for each set of known numbers.
    const all = unrolled(instruction(pc)?.fn ?? '', pc),
      // Elsewhere, the registers that the function writes are left out: a loop's counter is among them.
      own = all ? null : writtenBy(pc),
      told =
        '#' +
        JSON.stringify([
          s.g.map((v, r) => (own?.has(r) ? null : v?.f !== undefined ? 'f' + v.f : v?.n)),
          s.ex.map(e => [e.at, wide(e), e.value.f !== undefined ? 'f' + e.value.f : e.value.n]),
        ]);
    const key = context.join(',') + '@' + pc + (exactly ? told : ''),
      node = nodes.get(key);
    if (!node) {
      nodes.set(key, { key, pc, context, s, next: [] });
      todo.push(key);
      return key;
    }
    const old = node.s,
      t = {
        g: old.g.map((value, i) => join(value, s.g[i])),
        k: old.k.map((r, i) => (r === s.k[i] ? r : null)),
        sl: old.sl.filter(a => s.sl.some(b => same(a, b))),
        v: old.v.map((is, i) => is && s.v[i]),
        h: old.h.map((is, i) => is && s.h[i]),
        fl: old.fl && s.fl,
        un: old.un && s.un,
        xf: old.xf === s.xf ? s.xf : null,
        pub: common(old.pub, s.pub),
        ex: old.ex.filter(a => s.ex.some(b => same(a, b))),
      };
    if (!same(t, old)) {
      node.s = t;
      todo.push(key);
    }
    return key;
  };

  const g = Array.from({ length: 16 }, (_, r) => {
    if (r === RSP) return { f: 0 };
    if (!registers.has(r)) return null;
    if (numbers.has(r)) return { n: String(numbers.get(r)) };
    return PARAMETERS[r] ? { arg: r, by: 0 } : {};
  });
  peek?.(nodes);
  if (stack.size) needs.high = 16 + 8 * Math.max(...stack);
  visit(start, [], {
    g,
    k: g.map((value, r) => ((isCalled && SAVED.includes(r)) || value?.arg !== undefined ? r : null)),
    sl: [],
    v: Array(16).fill(false),
    h: Array(16).fill(false),
    fl: false,
    un: false,
    xf: null,
    pub: [...stack].reduce((list, i) => plus(list, 8 + 8 * i, 16 + 8 * i), [[0, 8]]),
    ex: [{ at: 0, value: { home: true } }],
  });

  for (let turns = 0; todo.length; turns++) {
    if (nodes.size > limit) return { error: 'it is too large' };
    if (!(turns & 4095) && Date.now() > until) return { error: 'it takes too long' };
    const n = nodes.get(todo.pop()),
      x = instruction(n.pc),
      fail = error => ({ error, at: x?.at, fn: x?.fn });
    Object.assign(n, { x, next: [], off: false, cuts: undefined, over: [] });
    if (!x) return fail('it leaves the program');
    if (x.exit) continue;
    if (x.error) return fail(x.error);

    const s = n.s,
      out = { ...s, g: [...s.g], k: [...s.k], v: [...s.v], h: [...s.h] },
      after = x.pc + x.len,
      top = s.g[RSP]?.f;
    const go = (pc, context = n.context) => n.next.push(visit(pc, context, out));
    // Something shows that isn't known to be the same: `places` in this node's state (see `sources`).
    const leak = (why, places) => {
      const id = n.key + ':' + why;
      if (!leaks.has(id)) leaks.set(id, { node: n.key, places: new Set() });
      places.forEach(p => leaks.get(id).places.add(p));
    };
    const secretsOf = mem => [mem.base, mem.index].filter(r => r !== null && !s.g[r]).map(r => 'g' + r);
    // Bytes that are a part of a known number.
    const part = (at, size) => {
      if (!exactly) return null;
      const e = s.ex.find(e => e.value.n !== undefined && e.at <= at && at + size <= e.at + wide(e));
      if (!e) return null;
      needs.ex.add(e.at);
      needs.bytes = plus(needs.bytes, at, at + size);
      return { n: String(piece(e.value.n, at - e.at, size)) };
    };
    // Eight bytes of the stack: what is known of them, and which register had them on entry.
    const slot = at => {
      const e = s.ex.find(e => e.at === at && wide(e) === 8);
      if (!e && part(at, 8)) return part(at, 8);
      if (!e && !within(s.pub, at, at + 8)) return null;
      if (e) needs.ex.add(at);
      needs.bytes = plus(needs.bytes, at, at + 8);
      return e?.value ?? {};
    };
    const firstAt = at => {
      const e = s.sl.find(e => e.at === at);
      if (e) needs.sl.add(at);
      return e?.r ?? null;
    };
    const load = (mem, size) => {
      const p = address(s, mem, exactly);
      if (!p) {
        leak('address', secretsOf(mem));
        return null;
      }
      if (p.f !== undefined) {
        needs.high = Math.max(needs.high, p.f + size);
        const whole = size === 8 ? slot(p.f) : part(p.f, size);
        if (whole) return whole;
        if (within(s.pub, p.f, p.f + size)) {
          needs.bytes = plus(needs.bytes, p.f, p.f + size);
          return {};
        }
      }
      if (given && p.arg !== undefined) {
        const v = given(p.arg, p.by, size);
        if (v !== null) {
          n.reads = v;
          return { n: String(v) };
        }
      }
      return released.has(n.key) ? {} : null;
    };
    const forget = (a, b) => {
      out.pub = without(out.pub, a, b);
      out.ex = exactly ? out.ex.flatMap(e => missed(e, a, b)) : out.ex.filter(e => e.at + 8 <= a || e.at >= b);
      out.sl = out.sl.filter(e => e.at + 8 <= a || e.at >= b);
    };
    const store = (p, size, value, r = null) => {
      if (p.f === undefined) {
        // Not at a known place on the stack. The mark claims that it isn't on the function's part of it at all.
        if (p.arg !== undefined) writes(p.arg, p.by, p.by + size);
        n.off = true;
        return;
      }
      const a = p.f,
        b = a + size;
      needs.low = Math.min(needs.low, a);
      needs.high = Math.max(needs.high, b);
      forget(a, b);
      n.cuts = [a, b];
      const inOrder = (p, q) => p.at - q.at;
      if (size === 8 && r !== null && (!keep || keep.sl.has(a))) out.sl = [...out.sl, { at: a, r }].sort(inOrder);
      if (value) for (const [from, to] of keep ? common([[a, b]], keep.bytes) : [[a, b]]) out.pub = plus(out.pub, from, to);
      const fits = exactly && size <= 8 && value?.n !== undefined && BigInt(value.n) < 1n << BigInt(8 * size);
      if (
        (size === 8 || fits) &&
        named(value) &&
        (!keep || (exactly ? [...keep.ex].some(at => a <= at && at < a + size) : keep.ex.has(a)))
      )
        out.ex = [...out.ex, size === 8 ? { at: a, value } : { at: a, size, value }].sort(inOrder);
    };

    if (/^(push|pop|call|ret)$/.test(x.flow) && top === undefined) return fail('it loses track of the stack pointer');
    switch (x.flow) {
      case undefined: {
        const values = x.reads.map(read => {
          if (read.k === 'g') return s.g[read.n];
          if (read.k === 'v') return s.v[read.n] ? {} : null;
          if (read.k === 'w') return s.v[read.n] && s.h[read.n] ? {} : null;
          if (read.k === 'm') return load(read.mem, read.size);
          const p = address(s, read.mem, exactly);
          if (!p && x.name === 'Prefetch') leak('address', secretsOf(read.mem));
          return p;
        });
        const [use, then] = flags(x),
          flagged = use === 'free' || s.fl,
          all = values.every(Boolean);
        if (!steady(x, exactly) && !(all && flagged)) leak('time', ['reads']);
        if (exactly && stuck(x, values, s.xf)) return fail('it works out a number in a way that a certificate has no words for');
        const known = flagged && (all || zeroes(x)),
          ran = known ? ((exactly ? exact(x, values, s.xf, tilt) : null) ?? counted(x, values, s.xf, exactly)) : {};
        let value = known ? result(x, values, ran, () => (needs.tilt = tilt)) : null;
        // The checker loses track of a place above the function's own part of the stack. That part goes down to all others.
        if (exactly && value?.f > 8) value = {};
        else if (exactly && value?.f < needs.low) needs.low = value.f;

        let r = null; // the register whose first value this moves
        if ((x.name === 'Mov' && /Size\.S64/.test(x.text)) || (x.name === 'Store' && /Width\.W64/.test(x.text))) {
          const [from] = x.reads;
          if (from?.k === 'g') r = s.k[from.n];
          else if (from?.k === 'm' && from.size === 8 && !released.has(n.key)) {
            const p = address(s, from.mem, exactly);
            if (p?.f !== undefined) r = firstAt(p.f);
          }
        }
        for (const to of x.writes) {
          if (to.k === 'g') {
            out.g[to.n] = value;
            out.k[to.n] = r;
          } else if (to.k === 'v') {
            out.v[to.n] = known;
            if (x.coding === 'Vex') out.h[to.n] = true;
          } else if (to.k === 'w') out.v[to.n] = out.h[to.n] = known;
          else {
            const p = address(s, to.mem, exactly);
            if (p) store(p, to.size, value, r);
            else leak('address', secretsOf(to.mem));
          }
        }
        if (x.sync) out.xf = null;
        else if (then !== 'keeps') out.xf = ran.flags ?? null;
        if (then === 'sets') out.fl = out.un = known;
        else if (then === 'mixes') {
          out.fl = s.fl && known;
          out.un = known && (s.fl || /UnaryOp\.(Inc|Dec)/.test(x.text));
        }
        go(after);
        break;
      }
      case 'jmp':
        go(after + x.by);
        break;
      case 'jcc': {
        if (s.xf && HOLDS[x.cc] && LOOKS[x.cc].every(i => s.xf[i] !== '-')) {
          go(HOLDS[x.cc](s.xf) ? after + x.by : after);
          break;
        }
        const carry = /^(B|Ae|Be|A)$/.test(x.cc);
        if (!s.fl && (!s.un || carry)) leak('branch', [carry ? 'fl' : 'un']);
        go(after + x.by);
        go(after);
        break;
      }
      case 'learip':
        out.g[x.reg] = {};
        out.k[x.reg] = null;
        go(after);
        break;
      case 'vzero':
        out.h = Array(16).fill(true);
        go(after);
        break;
      case 'pause':
        go(after);
        break;
      case 'push':
        out.g[RSP] = { f: top - 8 };
        store({ f: top - 8 }, 8, s.g[x.reg], s.k[x.reg]);
        go(after);
        break;
      case 'pop':
        needs.high = Math.max(needs.high, top + 8);
        out.g[RSP] = { f: top + 8 };
        out.k[x.reg] = firstAt(top);
        out.g[x.reg] = slot(top);
        go(after);
        break;
      case 'call': {
        const f = functions.find(f => f.address === after + x.by);
        const contract = f && !EXITS.test(f.name) ? summary(f, (((tilt + top - 8) % 64) + 64) % 64) : { inline: true };
        if (contract.error) return contract;
        // A contract doesn't say that what a function reads through a pointer to this stack is the same. If it needs that,
        // a small one is followed from here.
        if (!contract.inline && contract.size <= small && contract.rests.some(r => s.g[r]?.f !== undefined)) inline.add(n.key);
        if (!contract.inline && !inline.has(n.key)) {
          const base = top - 8;
          called.set(n.key, contract);
          n.cuts = [base, top];
          const lack = contract.registers.filter(r => !s.g[r]).map(r => 'g' + r);
          for (const i of contract.stack) if (!slot(top + 8 * i)) lack.push(`s${top + 8 * i}:8`);
          if (lack.length) leak('call', lack);
          if (contract.tilt !== undefined) needs.tilt = tilt;
          needs.low = Math.min(needs.low, base - contract.depth);
          needs.high = Math.max(needs.high, base + contract.high);
          out.g = s.g.map((value, r) => (r === RSP || SAVED.includes(r) ? value : contract.left.g[r] ? {} : null));
          out.k = s.k.map((r, i) => (SAVED.includes(i) ? r : null));
          out.v = [...contract.left.v];
          out.h = [...contract.left.h];
          out.fl = out.un = false;
          out.xf = null;
          forget(-Infinity, base + contract.high);
          for (const [r, [a, b]] of contract.wrote) {
            const p = s.g[r];
            if (p?.f !== undefined) {
              forget(p.f + a, p.f + b);
              n.over.push([p.f + a, p.f + b]);
            } else if (p?.arg !== undefined) writes(p.arg, p.by + a, p.by + b);
          }
          go(after);
          break;
        }
        if (n.context.filter(c => c === after).length > 1) return fail('it calls itself');
        out.g[RSP] = { f: top - 8 };
        store({ f: top - 8 }, 8, { c: after - start });
        go(after + x.by, [...n.context, after]);
        break;
      }
      case 'ret': {
        const there = slot(top),
          back = n.context.at(-1);
        if (back !== undefined) {
          if (there?.c !== back - start) return fail('it loses track of a return address');
          out.g[RSP] = { f: top + 8 };
          if (dead) {
            out.ex = out.ex.filter(e => e.at >= top + 8);
            out.sl = out.sl.filter(e => e.at >= top + 8);
            out.pub = common(out.pub, [[top + 8, 1 << 30]]);
            out.xf = null;
          }
          go(back, n.context.slice(0, -1));
          break;
        }
        if (!there?.home) return fail('it loses track of its return address');
        const lack = [...asked].filter(p => !s[p[0]][p.slice(1)]);
        if (lack.length) leak('result', lack);
        const now = { g: s.g.map(Boolean), v: s.v, h: s.h };
        left = left ? Object.fromEntries(Object.keys(now).map(l => [l, left[l].map((is, i) => is && now[l][i])])) : now;
        clobbers ||= isCalled && SAVED.some(r => s.k[r] !== r);
        break;
      }
      case 'stop':
        break;
      case 'jmpto':
        return fail('it has a jump through a table');
      default:
        return fail(`${x.name ?? x.flow} isn't handled`);
    }
  }
  return {
    start,
    exactly,
    nodes: [...nodes.values()],
    leaks: [...leaks.values()],
    needs,
    wrote,
    called,
    left,
    clobbers,
    registers,
    stack,
    released,
  };
}

// What an operation on values that are the same gives.
function result(x, values, ran, rounds) {
  const t = x.text;
  if (x.name === 'Alu' && zeroes(x)) return { n: '0' };
  if (zeroes(x)) return {};
  if (ran.n !== undefined) return { n: String(ran.n) };
  if ((/^(Mov|Lea)$/.test(x.name) && /Size\.S64/.test(t)) || (x.name === 'Store' && /Width\.W64/.test(t))) return values[0];
  if (x.name !== 'AluImm') return {};
  const [, sign, digits] = t.match(/Imm\.I64 \((pos|negsuc) (\d+)\)/) ?? [];
  if (!sign) return {};
  const constant = sign === 'pos' ? Number(digits) : -Number(digits) - 1;
  if (/AluOp\.Add/.test(t)) return moved(values[0], constant);
  if (/AluOp\.Sub/.test(t)) return values[0].arg === undefined ? moved(values[0], -constant) : {};
  // The stack pointer rounded down.
  if (/AluOp\.And/.test(t) && (constant === -32 || constant === -64) && values[0].f !== undefined) {
    const left = (values[0].f + rounds()) % -constant;
    return { f: values[0].f - (left < 0 ? left - constant : left) };
  }
  return {};
}

// ## Where a leak comes from
//
// A place in a node's state is 'g3' (a register), 'v3' or 'h3' (a vector register's lower or upper half), 'fl' or 'un' (the
// flags, and all but the carry), or 's-16:8' (bytes of the stack: where, and how many). This goes back from what a leak shows
// through all that it was worked out from. Where that ends is what has to be the same in both calls: the fewest parameters and
// loads, by these rules. Loads of the same bytes are followed together. Only if that ends at bytes that the function never
// wrote are they followed one by one, as 's-16:8:NODE', to say which it was.
//
// `lost` are loads from the stack of which nothing is known even when what was stored there is the same.
export function sources(run, lost) {
  for (const apart = new Set(); ;) {
    const before = apart.size,
      found = trace(run, lost, apart);
    if (apart.size === before) return found;
  }
}
function trace(run, lost, apart) {
  const byKey = new Map(run.nodes.map(n => [n.key, n])),
    before = new Map(run.nodes.map(n => [n.key, []])),
    seen = new Map(run.nodes.map(n => [n.key, new Set()])),
    todo = [];
  for (const n of run.nodes) for (const key of n.next) before.get(key).push(n);
  const found = {
    registers: new Set(), // parameters, by register, or another place that the function doesn't set
    stack: new Set(), // parameters on the stack, by number
    released: new Set(), // loads from elsewhere
    walked: new Set(), // loads from the stack that this went through
    blind: new Set(), // loads from an address that isn't known, as in a list where each gives the next
    results: new Set(), // [node, place] that a call leaves
    through: new Set(), // calls that write over what is wanted
  };
  const bytes = place =>
    place
      .match(/^s(-?\d+):(\d+)/)
      .slice(1)
      .map(Number);
  const isSecret = (s, place) => {
    if (place === 'fl') return !s.fl;
    if (place === 'un') return !s.un && !s.fl;
    if (place[0] !== 's') return !s[place[0]][place.slice(1)];
    const [at, size] = bytes(place);
    return !within(s.pub, at, at + size);
  };
  const want = (n, place) => {
    if (!isSecret(n.s, place) || seen.get(n.key).has(place)) return;
    seen.get(n.key).add(place);
    todo.push([n, place]);
  };
  // All that this node's operation reads.
  const reads = n => {
    if (zeroes(n.x)) return;
    for (const read of n.x.reads) {
      if (read.k === 'g' || read.k === 'v') want(n, read.k + read.n);
      else if (read.k === 'w') ['v', 'h'].forEach(half => want(n, half + read.n));
      else {
        for (const r of [read.mem.base, read.mem.index]) if (r !== null) want(n, 'g' + r);
        if (read.k !== 'm') continue;
        const p = address(n.s, read.mem, run.exactly);
        if (run.released.has(n.key)) continue;
        if (!p) found.blind.add(n.key);
        else if (p.f === undefined || lost.has(n.key)) found.released.add(n.key);
        else if (!within(n.s.pub, p.f, p.f + read.size)) {
          found.walked.add(n.key);
          const place = `s${p.f}:${read.size}`;
          want(n, apart.has(place) ? `${place}:${n.key}` : place);
        }
      }
    }
    if (flags(n.x)[0] === 'uses') want(n, 'fl');
  };

  for (const leak of run.leaks)
    for (const place of leak.places)
      if (place === 'reads') reads(byKey.get(leak.node));
      else want(byKey.get(leak.node), place);

  while (todo.length) {
    const [n, place] = todo.pop(),
      kind = place === 'fl' || place === 'un' ? 'flags' : place[0],
      number = Number(place.slice(1)),
      [at, size] = kind === 's' ? bytes(place) : [];
    if (n === run.nodes[0]) {
      const load = kind === 's' && place.split(':').slice(2).join(':');
      if (kind === 'g') found.registers.add(number);
      else if (at >= 8) for (let i = (at - 8) >> 3; 8 + 8 * i < at + size; i++) found.stack.add(i);
      else if (load) found.released.add(load);
      else if (kind === 's') apart.add(place);
      else found.registers.add(place);
    }
    for (const b of before.get(n.key)) {
      const x = b.x,
        top = b.s.g[RSP]?.f;
      if (x.flow === undefined && kind === 'flags') {
        const then = flags(x)[1];
        if (then === 'keeps') want(b, place);
        else {
          reads(b);
          if (then === 'mixes' && !(place === 'un' && /UnaryOp\.(Inc|Dec)/.test(x.text))) want(b, 'fl');
        }
      } else if (x.flow === undefined && kind === 's') {
        let covered = false;
        for (const to of x.writes.filter(to => to.k === 'm')) {
          const p = address(b.s, to.mem, run.exactly);
          if (p?.f === undefined || p.f + to.size <= at || p.f >= at + size) continue;
          reads(b);
          covered ||= p.f <= at && p.f + to.size >= at + size;
        }
        if (!covered) want(b, place);
      } else if (x.flow === undefined) {
        const halves = to => to.k === 'w' || (to.k === 'v' && (kind === 'v' || x.coding === 'Vex'));
        const to = x.writes.find(to => to.n === number && (kind === 'g' ? to.k === 'g' : halves(to)));
        if (!to) want(b, place);
        else if (kind !== 'h' || to.k === 'w') reads(b);
      } else if (x.flow === 'call' && run.called.has(b.key)) {
        if (kind === 's' && b.over.some(([from, to]) => from < at + size && at < to)) found.through.add(b.key);
        if (kind === 's' || (kind === 'g' && (number === RSP || SAVED.includes(number)))) want(b, place);
        else if (kind !== 'flags') found.results.add([b.key, place]);
      } else if (x.flow === 'pop' && place === 'g' + x.reg) want(b, `s${top}:8`);
      else if (x.flow === 'push' && kind === 's' && at >= top - 8 && at + size <= top) want(b, 'g' + x.reg);
      else if (x.flow !== 'learip' || place !== 'g' + x.reg) want(b, place);
    }
  }
  return found;
}
