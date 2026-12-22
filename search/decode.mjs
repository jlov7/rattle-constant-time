// From bytes to instructions as Rattle's compiler writes them down (`Inst`), for the forms that its encoder has. Nothing rests
// on this: AnTT encodes what it says with Rattle's own encoder and compares the bytes.
//
// An instruction is { text, name, len, ...what the analysis needs }:
//   reads, writes   {k: 'g' | 'v' | 'w', n} a register (general, or the lower half or all of a vector register),
//                   {k: 'm', mem, size} memory, {k: 'a', mem} an address
//   flow            for one that isn't an operation on those: 'jmp' 'jcc' 'call' 'ret' 'push' 'pop' ...
const CC = ['O', 'No', 'B', 'Ae', 'E', 'Ne', 'Be', 'A', 'S', 'Ns', 'P', 'Np', 'L', 'Ge', 'Le', 'G'];
const ALU = ['Add', 'Or', 'Adc', 'Sbb', 'And', 'Sub', 'Xor', 'Cmp'];
const W = { 1: 'W8', 2: 'W16', 4: 'W32', 8: 'W64' },
  S = { 4: 'S32', 8: 'S64' };
const Z = z => (z < 0n ? `(negsuc ${-z - 1n})` : `(pos ${z})`);
const R = n => `(r ${n})`,
  V = n => `(x ${n})`;
const memText = m =>
  m.base === null
    ? `(Mem.Scaled ${R(m.index)} Scale.X${m.scale} ${Z(m.disp)})`
    : m.index === null
      ? `(Mem.Base ${R(m.base)} ${Z(m.disp)})`
      : `(Mem.Indexed ${R(m.base)} ${R(m.index)} Scale.X${m.scale} ${Z(m.disp)})`;
const rmText = p => (p.reg !== undefined ? `(Rm.Reg ${R(p.reg)})` : `(Rm.Mem ${memText(p.mem)})`);
const xmText = p => (p.reg !== undefined ? `(Xm.Xmm ${V(p.reg)})` : `(Xm.Mem ${memText(p.mem)})`);
const g = n => ({ k: 'g', n }),
  v = n => ({ k: 'v', n }),
  w = n => ({ k: 'w', n }),
  m = (mem, size) => ({ k: 'm', mem, size }),
  a = mem => ({ k: 'a', mem });
const rm = (p, size) => (p.reg !== undefined ? g(p.reg) : m(p.mem, size)),
  xm = (p, size) => (p.reg !== undefined ? v(p.reg) : m(p.mem, size));
const ym = p => (p.reg !== undefined ? w(p.reg) : m(p.mem, 32));

// ## Operations on whole vector registers, by prefix and opcode
const WHOLE = new Map(),
  unary = new Set(),
  resizes = new Set();
const put = (p, o, t, { one = false, size = false, tail } = {}) => {
  const k = p + ':' + o.toString(16) + (tail === undefined ? '' : ':' + tail);
  WHOLE.set(k, t);
  if (one) unary.add(t);
  if (size) resizes.add(t);
};
{
  const lanes = {
    Add: [0x0ffc, 0x0ffd, 0x0ffe, 0x0fd4],
    Sub: [0x0ff8, 0x0ff9, 0x0ffa, 0x0ffb],
    Mul: [0, 0x0fd5, 0x3840, 0],
    Eq: [0x0f74, 0x0f75, 0x0f76, 0x3829],
    Gt: [0x0f64, 0x0f65, 0x0f66, 0x3837],
    MinSigned: [0x3838, 0x0fea, 0x3839, 0],
    MaxSigned: [0x383c, 0x0fee, 0x383d, 0],
    MinUnsigned: [0x0fda, 0x383a, 0x383b, 0],
    MaxUnsigned: [0x0fde, 0x383e, 0x383f, 0],
    UnpackLow: [0x0f60, 0x0f61, 0x0f62, 0x0f6c],
    UnpackHigh: [0x0f68, 0x0f69, 0x0f6a, 0x0f6d],
    AddClamped: [0x0fdc, 0x0fdd, 0, 0],
    SubClamped: [0x0fd8, 0x0fd9, 0, 0],
    AddClampedSigned: [0x0fec, 0x0fed, 0, 0],
    SubClampedSigned: [0x0fe8, 0x0fe9, 0, 0],
    Magnitude: [0x381c, 0x381d, 0x381e, 0],
    Extend: [0x3820, 0x3823, 0x3825, 0],
  };
  for (const [o, c] of Object.entries(lanes))
    c.forEach(
      (n, i) =>
        n &&
        put('66', n, `(Whole.Lanes LaneOp.${o} Width.W${8 << i})`, {
          one: o === 'Magnitude' || o === 'Extend',
          size: o === 'Extend',
        }),
    );
  const packed = {
    Andps: ['', 0x0f54],
    Andnps: ['', 0x0f55],
    Orps: ['', 0x0f56],
    Xorps: ['', 0x0f57],
    Packsswb: ['66', 0x0f63],
    Packssdw: ['66', 0x0f6b],
    Packuswb: ['66', 0x0f67],
    Packusdw: ['66', 0x382b],
    Pshufb: ['66', 0x3800],
    Pmulhuw: ['66', 0x0fe4],
    Pmuludq: ['66', 0x0ff4],
    Pmuldq: ['66', 0x3828],
    Pmaddwd: ['66', 0x0ff5],
    Psadbw: ['66', 0x0ff6],
    Cvtdq2ps: ['', 0x0f5b],
    Pmulhw: ['66', 0x0fe5],
    Cvttps2dq: ['f3', 0x0f5b],
    Cvtps2pd: ['', 0x0f5a],
    Cvtpd2ps: ['66', 0x0f5a],
    Cvtdq2pd: ['f3', 0x0fe6],
    Cvttpd2dq: ['66', 0x0fe6],
    Pmaddubsw: ['66', 0x3804],
  };
  for (const [o, [p, n]] of Object.entries(packed))
    put(p, n, `(Whole.Packed PackedOp.${o})`, { one: o.startsWith('Cv'), size: /2pd|pd2/.test(o) });
  for (const [f, p] of [
    ['F32', ''],
    ['F64', '66'],
  ]) {
    for (const [o, n] of [
      ['Add', 0x0f58],
      ['Mul', 0x0f59],
      ['Sub', 0x0f5c],
      ['Div', 0x0f5e],
      ['Min', 0x0f5d],
      ['Max', 0x0f5f],
    ])
      put(p, n, `(Whole.Floats FloatLaneOp.${o} Float.${f})`);
    put(p, 0x0f51, `(Whole.Floats (FloatLaneOp.Of FloatUn.Sqrt) Float.${f})`, { one: true });
    for (const [o, t] of [
      ['Eq', 0],
      ['Lt', 1],
      ['Le', 2],
      ['Ne', 4],
    ])
      put(p, 0x0fc2, `(Whole.Floats FloatLaneOp.${o} Float.${f})`, { tail: t });
    for (const [o, t] of [
      ['Trunc', 11],
      ['Floor', 9],
      ['Ceil', 10],
      ['RoundEven', 8],
    ])
      put('66', f === 'F32' ? 0x3a08 : 0x3a09, `(Whole.Floats (FloatLaneOp.Of FloatUn.${o}) Float.${f})`, {
        one: true,
        tail: t,
      });
  }
  for (const [o, c] of [
    ['Shl', [0, 0x0ff1, 0x0ff2, 0x0ff3]],
    ['Shr', [0, 0x0fd1, 0x0fd2, 0x0fd3]],
    ['Sar', [0, 0x0fe1, 0x0fe2, 0]],
  ])
    c.forEach((n, i) => n && put('66', n, `(Whole.ShiftAll ShiftOp.${o} Width.W${8 << i})`, { size: true }));
}
const spread = { 0x3878: 'W8', 0x3879: 'W16', 0x3858: 'W32', 0x3859: 'W64' };

export function decode(b, at) {
  let i = at;
  const u8 = () => {
    if (i >= b.length) throw Error('past the end');
    return b[i++];
  };
  const le = n => {
      let t = 0n;
      for (let k = 0; k < n; k++) t |= BigInt(u8()) << BigInt(8 * k);
      return t;
    },
    si = n => BigInt.asIntN(8 * n, le(n));
  let p66 = false,
    rep = '',
    lock = false,
    rex = 0,
    c = u8();
  for (; ; c = u8()) {
    if (c === 0x66) p66 = true;
    else if (c === 0xf2) rep = 'f2';
    else if (c === 0xf3) rep = 'f3';
    else if (c === 0xf0) lock = true;
    else break;
  }
  const bad = why => {
    throw Object.assign(Error(why ?? `no form for ${Buffer.from(b.subarray(at, Math.min(i + 4, b.length))).toString('hex')}`), {
      unknown: true,
    });
  };
  const done = o => ({ ...o, at, len: i - at });
  let modrm, xreg, xrm;
  const operand = () => {
    const t = u8(),
      mod = t >> 6,
      low = t & 7;
    modrm = t;
    xreg = ((t >> 3) & 7) | ((rex & 4) << 1);
    if (mod === 3) return { reg: low | ((rex & 1) << 3) };
    let base = low | ((rex & 1) << 3),
      index = null,
      scale = 1;
    if (low === 4) {
      const s = u8();
      scale = 1 << (s >> 6);
      const x = ((s >> 3) & 7) | ((rex & 2) << 2);
      index = x === 4 ? null : x;
      base = (s & 7) | ((rex & 1) << 3);
      if ((s & 7) === 5 && mod === 0) {
        if (index === null) bad();
        return { mem: { base: null, index, scale, disp: si(4) } };
      }
    } else if (low === 5 && mod === 0) return { rip: si(4) };
    return { mem: { base, index, scale, disp: mod === 0 ? 0n : mod === 1 ? si(1) : si(4) } };
  };
  const op = (coding, text, row) =>
    done({ text: `Inst.Op Coding.${coding} (Op.${text})`, name: text.split(' ')[0], coding, ...row });

  // ## VEX
  if (c === 0xc5 || c === 0xc4) {
    let map = 1,
      wide = 0,
      t = u8();
    if (c === 0xc5) rex = ((~t >> 7) & 1) << 2;
    else {
      rex = (~t >> 5) & 7;
      map = t & 31;
      t = u8();
      wide = t >> 7;
    }
    const second = (~t >> 3) & 15,
      L = (t >> 2) & 1,
      p = ['', '66', 'f3', 'f2'][t & 3],
      o = [0, 0x0f00, 0x3800, 0x3a00][map] + u8();
    if (o === 0x0f77) return L ? bad() : done({ text: 'Inst.Vzeroupper', name: 'Vzeroupper', flow: 'vzero' });
    // integers under VEX
    const sz = wide ? 8 : 4,
      ss = `Size.${S[sz]}`;
    if (o === 0x38f2 && p === '') {
      const q = operand();
      return op('Plain', `Three ThreeOp.Andn ${ss} ${R(xreg)} ${rmText(q)} ${R(second)}`, {
        reads: [rm(q, sz), g(second)],
        writes: [g(xreg)],
      });
    }
    if (o === 0x38f3 && p === '') {
      const q = operand(),
        d = xreg & 7;
      return op('Plain', `Bits BitsOp.${{ 3: 'Blsi', 1: 'Blsr' }[d] ?? bad()} ${ss} ${R(second)} ${rmText(q)}`, {
        reads: [rm(q, sz)],
        writes: [g(second)],
      });
    }
    if (o === 0x38f5 || o === 0x38f7) {
      const n = o === 0x38f5 ? { f2: 'Pdep', f3: 'Pext' }[p] : { 66: 'Shlx', f2: 'Shrx', f3: 'Sarx' }[p];
      if (!n) bad();
      const q = operand();
      return op('Plain', `Three ThreeOp.${n} ${ss} ${R(xreg)} ${rmText(q)} ${R(second)}`, {
        reads: [rm(q, sz), g(second)],
        writes: [g(xreg)],
      });
    }
    if (o === 0x38f6 && p === 'f2') {
      const q = operand();
      return op('Plain', `Mulx ${ss} ${R(xreg)} ${R(second)} ${rmText(q)}`, {
        reads: [g(2), rm(q, sz)],
        writes: [g(second), g(xreg)],
      });
    }
    if (o === 0x3af0 && p === 'f2') {
      const q = operand(),
        n = u8();
      return op('Plain', `Rorx ${ss} ${R(xreg)} ${rmText(q)} ${n}`, { reads: [rm(q, sz)], writes: [g(xreg)] });
    }
    return vector('Vex', p, o, second, L, wide);
  }
  if ((c & 0xf0) === 0x40) {
    rex = c & 15;
    c = u8();
  }
  const W1 = rex >> 3,
    size = W1 ? 8 : p66 ? 2 : 4,
    s = W1 ? 8 : 4,
    SS = `Size.${S[s]}`;
  const wd = n => `Width.${W[n]}`;
  const imm = n => (n === 8 ? (z => [`(Imm.I64 ${Z(z)})`])(si(4)) : [`(Imm.I${8 * n} ${le(n)})`]);
  if (c === 0x0f) {
    c = u8();
    let o = 0x0f00 + c;
    if (c === 0x38) o = 0x3800 + u8();
    else if (c === 0x3a) o = 0x3a00 + u8();
    const p = rep || (p66 ? '66' : '');
    if (lock) {
      const q = operand();
      if (!q.mem) bad();
      const n = o & 1 ? size : 1;
      const t = { 0x0fc0: 'Add', 0x0fc1: 'Add', 0x0fb0: 'CompareSwap', 0x0fb1: 'CompareSwap' }[o] ?? bad();
      return sync(t, n, q.mem);
    }
    if (o === 0x0f05) return done({ text: '', name: 'syscall', flow: 'system' });
    if (o === 0x0f0b) return done({ text: 'Inst.Ud2', name: 'Ud2', flow: 'stop' });
    if (o === 0x0f18) {
      const q = operand();
      if (!q.mem || xreg !== 1) bad();
      return op('Plain', `Prefetch ${memText(q.mem)}`, { reads: [a(q.mem)], writes: [] });
    }
    if ((o & ~15) === 0x0f40 && p === '') {
      const q = operand();
      return op('Plain', `Cmov Cond.${CC[o & 15]} ${SS} ${R(xreg)} ${rmText(q)}`, {
        reads: [g(xreg), rm(q, s)],
        writes: [g(xreg)],
      });
    }
    if ((o & ~15) === 0x0f80) {
      const z = si(4);
      return done({
        text: `Inst.Jcc Cond.${CC[o & 15]} (Rel.Near ${Z(z)})`,
        name: 'Jcc',
        flow: 'jcc',
        by: Number(z),
        cc: CC[o & 15],
      });
    }
    if ((o & ~15) === 0x0f90) {
      const q = operand();
      return op('Plain', `Set Cond.${CC[o & 15]} ${rmText(q)}`, { reads: [rm(q, 1)], writes: [rm(q, 1)] });
    }
    if ({ 0x0fa3: 1, 0x0fab: 1, 0x0fbb: 1 }[o]) {
      const q = operand();
      if (q.reg === undefined) bad();
      const n = { 0x0fa3: 'Test', 0x0fab: 'Set', 0x0fbb: 'Flip' }[o];
      return op('Plain', `Bit BitOp.${n} ${SS} ${R(q.reg)} ${R(xreg)}`, {
        reads: [g(q.reg), g(xreg)],
        writes: n === 'Test' ? [] : [g(q.reg)],
      });
    }
    if (o === 0x0faf) {
      const q = operand();
      return op('Plain', `Imul ${SS} ${R(xreg)} ${rmText(q)}`, { reads: [g(xreg), rm(q, s)], writes: [g(xreg)] });
    }
    if ({ 0x0fb6: 1, 0x0fb7: 1, 0x0fbe: 1, 0x0fbf: 1 }[o] && p === '') {
      const q = operand(),
        n = o & 1 ? 2 : 1;
      return o < 0x0fb8
        ? W1
          ? bad()
          : op('Plain', `Movzx Narrow.N${8 * n} ${R(xreg)} ${rmText(q)}`, { reads: [rm(q, n)], writes: [g(xreg)] })
        : op('Plain', `Movsx Narrow.N${8 * n} ${SS} ${R(xreg)} ${rmText(q)}`, { reads: [rm(q, n)], writes: [g(xreg)] });
    }
    if (p === 'f3' && { 0x0fb8: 1, 0x0fbc: 1, 0x0fbd: 1 }[o]) {
      const q = operand();
      return op(
        'Plain',
        `Bits BitsOp.${{ 0x0fb8: 'Popcnt', 0x0fbc: 'Tzcnt', 0x0fbd: 'Lzcnt' }[o]} ${SS} ${R(xreg)} ${rmText(q)}`,
        { reads: [rm(q, s)], writes: [g(xreg)] },
      );
    }
    if ((o & ~7) === 0x0fc8) {
      const n = (o & 7) | ((rex & 1) << 3);
      return op('Plain', `Unary UnaryOp.Swap ${wd(s)} (Rm.Reg ${R(n)})`, { reads: [g(n)], writes: [g(n)] });
    }
    return vector('Plain', p, o, null, 0, W1);
  }
  const alone = (text, flow, more) => done({ text: 'Inst.' + text, name: text.split(' ')[0], flow, ...more });
  if (c < 0x40 && (c & 7) < 4) {
    const n = c & 1 ? size : 1,
      q = operand(),
      o = ALU[c >> 3],
      d = o === 'Cmp';
    return c & 2
      ? op('Plain', `Alu AluOp.${o} ${wd(n)} ${R(xreg)} ${rmText(q)}`, {
          reads: [g(xreg), rm(q, n)],
          writes: d ? [] : [g(xreg)],
        })
      : op('Plain', `AluTo AluOp.${o} ${wd(n)} ${rmText(q)} ${R(xreg)}`, {
          reads: [rm(q, n), g(xreg)],
          writes: d ? [] : [rm(q, n)],
        });
  }
  if ((c & ~7) === 0x50) return alone(`Push ${R((c & 7) | ((rex & 1) << 3))}`, 'push', { reg: (c & 7) | ((rex & 1) << 3) });
  if ((c & ~7) === 0x58) return alone(`Pop ${R((c & 7) | ((rex & 1) << 3))}`, 'pop', { reg: (c & 7) | ((rex & 1) << 3) });
  if (c === 0x63 && W1) {
    const q = operand();
    return op('Plain', `Movsxd ${R(xreg)} ${rmText(q)}`, { reads: [rm(q, 4)], writes: [g(xreg)] });
  }
  if (c === 0x69 || c === 0x6b) {
    const q = operand(),
      z = si(c === 0x69 ? 4 : 1);
    return op('Plain', `ImulImm ${SS} ${R(xreg)} ${rmText(q)} ${Z(z)}`, { reads: [rm(q, s)], writes: [g(xreg)] });
  }
  if ((c & ~15) === 0x70) {
    const z = si(1);
    return alone(`Jcc Cond.${CC[c & 15]} (Rel.Short ${Z(z)})`, 'jcc', { by: Number(z), cc: CC[c & 15] });
  }
  if (c === 0x80 || c === 0x81 || c === 0x83) {
    const n = c === 0x80 ? 1 : size,
      q = operand(),
      o = ALU[xreg & 7];
    let t;
    if (c === 0x83) {
      const z = si(1);
      t = n === 8 ? `(Imm.I64 ${Z(z)})` : `(Imm.I${8 * n} ${BigInt.asUintN(8 * n, z)})`;
    } else t = imm(n)[0];
    return op('Plain', `AluImm AluOp.${o} ${rmText(q)} ${t}`, { reads: [rm(q, n)], writes: o === 'Cmp' ? [] : [rm(q, n)] });
  }
  if (c === 0x84 || c === 0x85) {
    const n = c & 1 ? size : 1,
      q = operand();
    return op('Plain', `Test ${wd(n)} ${rmText(q)} ${R(xreg)}`, { reads: [rm(q, n), g(xreg)], writes: [] });
  }
  if (c === 0x86 || c === 0x87) {
    const n = c & 1 ? size : 1,
      q = operand();
    if (!q.mem) bad();
    return sync('Swap', n, q.mem);
  }
  if (c === 0x88 || c === 0x89) {
    const n = c & 1 ? size : 1,
      q = operand();
    if (!q.mem) bad();
    return op('Plain', `Store ${wd(n)} ${memText(q.mem)} ${R(xreg)}`, { reads: [g(xreg)], writes: [m(q.mem, n)] });
  }
  if (c === 0x8b && !p66) {
    const q = operand();
    if (q.rip !== undefined) bad();
    return op('Plain', `Mov ${SS} ${R(xreg)} ${rmText(q)}`, { reads: [rm(q, s)], writes: [g(xreg)] });
  }
  if (c === 0x8d) {
    const q = operand();
    if (q.rip !== undefined)
      return W1 ? alone(`LeaRip ${R(xreg)} ${Z(q.rip)}`, 'learip', { reg: xreg, by: Number(q.rip) }) : bad();
    if (!q.mem) bad();
    return op('Plain', `Lea ${SS} ${R(xreg)} ${memText(q.mem)}`, { reads: [a(q.mem)], writes: [g(xreg)] });
  }
  if (c === 0x90 && rep === 'f3') return alone('Pause', 'pause');
  if (c === 0x99) return op('Plain', `Cdq ${SS}`, { reads: [g(0)], writes: [g(2)] });
  if ((c & ~7) === 0xb8) {
    const n = (c & 7) | ((rex & 1) << 3);
    const u = le(W1 ? 8 : 4);
    return op('Plain', `Const ${R(n)} ${u}`, { reads: [], writes: [g(n)] });
  }
  if (c === 0xc1 || c === 0xd3) {
    const q = operand(),
      o = { 0: 'Rol', 4: 'Shl', 5: 'Shr', 7: 'Sar' }[xreg & 7] ?? bad();
    return c === 0xc1
      ? op('Plain', `Shift ShiftOp.${o} ${SS} ${rmText(q)} ${u8()}`, { reads: [rm(q, s)], writes: [rm(q, s)] })
      : op('Plain', `ShiftCl ShiftOp.${o} ${SS} ${rmText(q)}`, { reads: [rm(q, s), g(1)], writes: [rm(q, s)] });
  }
  if (c === 0xc3) return alone('Ret', 'ret');
  if (c === 0xc6 || c === 0xc7) {
    const n = c & 1 ? size : 1,
      q = operand();
    if (q.mem) return op('Plain', `StoreImm ${memText(q.mem)} ${imm(n)[0]}`, { reads: [], writes: [m(q.mem, n)] });
    if (n !== 8) bad();
    const u = BigInt.asUintN(64, si(4));
    return op('Plain', `Const ${R(q.reg)} ${u}`, { reads: [], writes: [g(q.reg)] });
  }
  if (c === 0xe8) {
    const z = si(4);
    return alone(`Call ${Z(z)}`, 'call', { by: Number(z) });
  }
  if (c === 0xe9) {
    const z = si(4);
    return alone(`Jmp (Rel.Near ${Z(z)})`, 'jmp', { by: Number(z) });
  }
  if (c === 0xeb) {
    const z = si(1);
    return alone(`Jmp (Rel.Short ${Z(z)})`, 'jmp', { by: Number(z) });
  }
  if (c === 0xf6 || c === 0xf7) {
    const n = c & 1 ? size : 1,
      q = operand(),
      d = xreg & 7;
    if (d === 0) return op('Plain', `TestImm ${rmText(q)} ${imm(n)[0]}`, { reads: [rm(q, n)], writes: [] });
    if (d === 2 || d === 3)
      return op('Plain', `Unary UnaryOp.${d === 2 ? 'Not' : 'Neg'} ${wd(n)} ${rmText(q)}`, {
        reads: [rm(q, n)],
        writes: [rm(q, n)],
      });
    if (d < 4 || c === 0xf6 || p66) bad();
    const o = ['Mul', 'Imul', 'Div', 'Idiv'][d - 4];
    return op('Plain', `Wide WideOp.${o} ${SS} ${rmText(q)}`, {
      reads: [g(0), g(d < 6 ? 0 : 2), rm(q, s)],
      writes: [g(0), g(2)],
      divides: d >= 6,
    });
  }
  if (c === 0xfe || c === 0xff) {
    const n = c & 1 ? size : 1,
      q = operand(),
      d = xreg & 7;
    if (d < 2)
      return op('Plain', `Unary UnaryOp.${d ? 'Dec' : 'Inc'} ${wd(n)} ${rmText(q)}`, { reads: [rm(q, n)], writes: [rm(q, n)] });
    if (c === 0xff && q.reg !== undefined && d === 2) return alone(`CallTo ${R(q.reg)}`, 'callto', { reg: q.reg });
    if (c === 0xff && q.reg !== undefined && d === 4) return alone(`JmpTo ${R(q.reg)}`, 'jmpto', { reg: q.reg });
    bad();
  }
  return bad();

  function sync(t, n, mem) {
    const r = xreg;
    return done({
      text: `Inst.Sync SyncOp.${t} Width.${W[n]} ${memText(mem)} ${R(r)}`,
      name: 'Sync',
      sync: t,
      reads: [...(t === 'CompareSwap' ? [g(0)] : []), m(mem, n), g(r)],
      writes: [g(t === 'CompareSwap' ? 0 : r), m(mem, n)],
    });
  }

  // ## Vector registers, whose second register is `second` under VEX and the destination without it
  function vector(coding, p, o, second, L, wide) {
    const vex = coding === 'Vex',
      q = operand();
    if (q.rip !== undefined) bad();
    const f = { f3: 'F32', f2: 'F64' }[p],
      fs = f === 'F32' ? 4 : 8,
      d = xreg,
      z = vex ? second : d,
      ss = `Size.${S[wide ? 8 : 4]}`,
      s = wide ? 8 : 4;
    const lone = () => {
      if (vex && second !== 0) bad();
    };
    const long = (text, row) => op('Vex', `Long (Long.${text})`, { ...row, name: 'Long.' + text.split(' ')[0] });
    if (o === 0x0f10 || o === 0x0f11) {
      lone();
      if (!q.mem) bad();
      if (p === '')
        return L
          ? o & 1
            ? long(`Store ${memText(q.mem)} ${V(d)}`, { reads: [a(q.mem), w(d)], writes: [m(q.mem, 32)] })
            : long(`Load ${V(d)} ${memText(q.mem)}`, { reads: [a(q.mem), m(q.mem, 32)], writes: [w(d)] })
          : o & 1
            ? op(coding, `VecStore ${memText(q.mem)} ${V(d)}`, { reads: [a(q.mem), v(d)], writes: [m(q.mem, 16)] })
            : op(coding, `VecLoad ${V(d)} ${memText(q.mem)}`, { reads: [a(q.mem), m(q.mem, 16)], writes: [v(d)] });
      if (!f || L) bad();
      return o & 1
        ? op(coding, `FloatStore Float.${f} ${memText(q.mem)} ${V(d)}`, { reads: [v(d)], writes: [m(q.mem, fs)] })
        : op(coding, `FloatLoad Float.${f} ${V(d)} ${memText(q.mem)}`, { reads: [m(q.mem, fs)], writes: [v(d)] });
    }
    if (o === 0x0f28 && p === '') {
      lone();
      if (q.reg === undefined) bad();
      return L
        ? long(`Move ${V(d)} ${V(q.reg)}`, { reads: [w(q.reg)], writes: [w(d)] })
        : op(coding, `Movaps ${V(d)} ${V(q.reg)}`, { reads: [v(q.reg)], writes: [v(d)] });
    }
    if (p === '66' && o === 0x0f6e && !L) {
      lone();
      if (q.reg === undefined) bad();
      return op(coding, `ToXmm ${ss} ${V(d)} ${R(q.reg)}`, { reads: [g(q.reg)], writes: [v(d)] });
    }
    if (p === '66' && o === 0x0f7e && !L) {
      lone();
      if (q.reg === undefined) bad();
      return op(coding, `FromXmm ${ss} ${R(q.reg)} ${V(d)}`, { reads: [v(d)], writes: [g(q.reg)] });
    }
    if (p === '66' && o === 0x0f70) {
      lone();
      const n = u8();
      if (q.reg === undefined) bad();
      return L
        ? long(`Pshufd ${V(d)} ${V(q.reg)} ${n}`, { reads: [w(q.reg)], writes: [w(d)] })
        : op(coding, `Pshufd ${V(d)} ${V(q.reg)} ${n}`, { reads: [v(q.reg)], writes: [v(d)] });
    }
    if (p === '66' && o >= 0x0f71 && o <= 0x0f73) {
      const n = u8(),
        x = q.reg ?? bad(),
        t = { 6: 'Shl', 2: 'Shr', 4: 'Sar' }[d & 7] ?? bad(),
        wo = `Width.${['W16', 'W32', 'W64'][o - 0x0f71]}`,
        to = vex ? second : x;
      return L
        ? long(`Shift ShiftOp.${t} ${wo} ${V(to)} ${V(x)} ${n}`, { reads: [w(x)], writes: [w(to)] })
        : op(coding, `ShiftLanes ShiftOp.${t} ${wo} ${V(to)} ${V(x)} ${n}`, { reads: [v(x)], writes: [v(to)] });
    }
    const signs = { '66:fd7': 'W8', ':f50': 'W32', '66:f50': 'W64' }[p + ':' + o.toString(16)];
    if (signs) {
      lone();
      const x = q.reg ?? bad();
      return L
        ? long(`Signs Width.${signs} ${R(d)} ${V(x)}`, { reads: [w(x)], writes: [g(d)] })
        : op(coding, `Signs Width.${signs} ${R(d)} ${V(x)}`, { reads: [v(x)], writes: [g(d)] });
    }
    if (f && !L) {
      const t = { 0x0f58: 'Add', 0x0f59: 'Mul', 0x0f5c: 'Sub', 0x0f5e: 'Div', 0x0f51: '(FloatOp.Of FloatUn.Sqrt)' }[o];
      if (t)
        return op(coding, `FloatArith ${t[0] === '(' ? t : 'FloatOp.' + t} Float.${f} ${V(d)} ${V(z)} ${xmText(q)}`, {
          reads: [v(z), xm(q, fs)],
          writes: [v(d)],
          divides: t === 'Div' || t[0] === '(',
          float: true,
        });
      if (o === 0x0f2a)
        return op(coding, `IntToFloat Float.${f} ${ss} ${V(d)} ${V(z)} ${rmText(q)}`, {
          reads: [v(z), rm(q, s)],
          writes: [v(d)],
          float: true,
        });
      if (o === 0x0f2c) {
        lone();
        return op(coding, `FloatToInt Float.${f} ${ss} ${R(d)} ${xmText(q)}`, {
          reads: [xm(q, fs)],
          writes: [g(d)],
          float: true,
        });
      }
      if (o === 0x0f5a) {
        const to = f === 'F32' ? 'F64' : 'F32';
        return op(coding, `FloatToFloat Float.${to} ${V(d)} ${V(z)} ${xmText(q)}`, {
          reads: [v(z), xm(q, fs)],
          writes: [v(d)],
          float: true,
        });
      }
    }
    if (o === 0x0f2e && !L) {
      lone();
      const t = p === '' ? 'F32' : p === '66' ? 'F64' : bad();
      return op(coding, `Ucomis Float.${t} ${V(d)} ${xmText(q)}`, {
        reads: [v(d), xm(q, t === 'F32' ? 4 : 8)],
        writes: [],
        float: true,
      });
    }
    if (vex && p === '66' && o === 0x38b9 && !L) {
      const t = wide ? 'F64' : 'F32';
      return op(coding, `Fma Float.${t} ${V(d)} ${V(z)} ${xmText(q)}`, {
        reads: [v(d), v(z), xm(q, wide ? 8 : 4)],
        writes: [v(d)],
        float: true,
      });
    }
    if (vex && p === '66' && (o === 0x38b8 || o === 0x3a4c)) {
      let t = wide ? 'Doubles' : 'Singles';
      if (o === 0x3a4c) {
        t = 'Tops';
        if (u8() !== d * 16) bad();
      }
      return L
        ? long(`Mix Mix.${t} ${V(d)} ${V(z)} ${xmText(q)}`, { reads: [w(d), w(z), ym(q)], writes: [w(d)] })
        : op(coding, `MixLanes Mix.${t} ${V(d)} ${V(z)} ${xmText(q)}`, { reads: [v(d), v(z), xm(q, 16)], writes: [v(d)] });
    }
    if (vex && L && p === '66') {
      if (o === 0x3a38) {
        const x = q.reg ?? bad(),
          n = u8();
        return long(`Insert ${V(d)} ${V(z)} ${V(x)} ${n ? 'true' : 'false'}`, { reads: [w(z), v(x)], writes: [w(d)] });
      }
      if (o === 0x3a39) {
        const x = q.reg ?? bad();
        lone();
        if (u8() !== 1) bad();
        return long(`Extract ${V(x)} ${V(d)}`, { reads: [w(d)], writes: [v(x)] });
      }
      if (o === 0x3a00 && wide) {
        const x = q.reg ?? bad();
        lone();
        return long(`Vpermq ${V(d)} ${V(x)} ${u8()}`, { reads: [w(x)], writes: [w(d)] });
      }
      if ((o & ~0x1f) === 0x3820 && { 0: 1, 3: 1, 5: 1 }[o & 15]) {
        lone();
        return long(`Widen ${o < 0x3830} Width.${{ 0: 'W8', 3: 'W16', 5: 'W32' }[o & 15]} ${V(d)} ${xmText(q)}`, {
          reads: [xm(q, 16)],
          writes: [w(d)],
        });
      }
      if ((o & ~0x1f) === 0x3820 && { 1: 1, 4: 1 }[o & 15]) {
        lone();
        const x = q.reg ?? bad();
        return long(`Grow ${o < 0x3830} ${o & 4 ? 'Width.W16 Width.W64' : 'Width.W8 Width.W32'} ${V(d)} ${V(x)}`, {
          reads: [v(x)],
          writes: [w(d)],
        });
      }
      if (spread[o]) {
        lone();
        const n = { W8: 1, W16: 2, W32: 4, W64: 8 }[spread[o]];
        return long(
          `Broadcast Width.${spread[o]} ${V(d)} ${q.reg !== undefined ? `(Lane.Xmm ${V(q.reg)})` : `(Lane.Mem ${memText(q.mem)})`}`,
          { reads: [q.reg !== undefined ? v(q.reg) : m(q.mem, n)], writes: [w(d)] },
        );
      }
    }
    let by = WHOLE.get(p + ':' + o.toString(16)),
      tail;
    if (!by && (o === 0x0fc2 || o === 0x3a08 || o === 0x3a09)) {
      tail = u8();
      by = WHOLE.get(p + ':' + o.toString(16) + ':' + tail);
    }
    if (p === '66' && o === 0x3a0f) by = `(Whole.Align ${u8()})`;
    if (vex && p === '66' && (o === 0x3847 || o === 0x3845 || o === 0x3846))
      by = `(Whole.ShiftBy ShiftOp.${{ 0x3847: 'Shl', 0x3845: 'Shr', 0x3846: 'Sar' }[o]} Width.${wide ? 'W64' : 'W32'})`;
    let one = unary.has(by),
      size = resizes.has(by);
    if (vex && !L && p === '66' && spread[o]) {
      by = `(Whole.Spread Width.${spread[o]})`;
      one = size = true;
    }
    if (!by) bad();
    if (vex && L && size) {
      lone();
      const t = { Cvtdq2pd: 'true', Cvtps2pd: 'false' }[by.match(/PackedOp\.(\w+)/)?.[1]] ?? bad();
      return long(`WidenFloats ${t} ${V(d)} ${xmText(q)}`, { reads: [xm(q, 16)], writes: [w(d)], float: true });
    }
    if (one && vex) lone();
    const first = one ? d : z,
      float = /Floats|Cvt/.test(by),
      divides = /FloatLaneOp\.Div|Sqrt/.test(by);
    const same = { by, float, divides };
    return L
      ? long(`Vector ${by} ${V(d)} ${V(first)} ${xmText(q)}`, { reads: [w(first), ym(q)], writes: [w(d)], ...same })
      : op(coding, `Vector ${by} ${V(d)} ${V(first)} ${xmText(q)}`, { reads: [v(first), xm(q, 16)], writes: [v(d)], ...same });
  }
}

// ## The functions of an executable
export function functions(elf) {
  const d = new DataView(elf.buffer, elf.byteOffset, elf.byteLength),
    n = x => Number(d.getBigUint64(x, true)),
    at = n(0x28),
    count = d.getUint16(0x3c, true),
    sections = [];
  for (let i = 0; i < count; i++) {
    const h = at + i * 64;
    sections.push({
      type: d.getUint32(h + 4, true),
      address: n(h + 16),
      offset: n(h + 24),
      size: n(h + 32),
      link: d.getUint32(h + 40, true),
    });
  }
  const table = sections.find(s => s.type === 2),
    names = sections[table.link],
    out = [];
  for (let o = table.offset; o < table.offset + table.size; o += 24) {
    const name = d.getUint32(o, true),
      info = elf[o + 4],
      shndx = d.getUint16(o + 6, true),
      value = n(o + 8),
      size = n(o + 16);
    if ((info & 15) !== 2 || !size) continue;
    const s = sections[shndx];
    let e = names.offset + name;
    while (elf[e]) e++;
    out.push({
      name: Buffer.from(elf.subarray(names.offset + name, e)).toString(),
      address: value,
      size,
      bytes: elf.subarray(s.offset + value - s.address, s.offset + value - s.address + size),
    });
  }
  return out;
}
