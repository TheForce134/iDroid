// SPDX-License-Identifier: GPL-3.0-or-later
// Experimental software FEAT_LSE (CAS, CASP, SWP, LD<op>) with load/store-exclusive loops.
#pragma once
#include <cstdint>

namespace idroid::lse {

// One ldaxr/stlxr loop. `next` computes the new value; `write` false leaves memory alone.
#define IDROID_RMW(SUF, W)                                                                \
  do {                                                                                    \
    asm volatile("ldaxr" SUF " %" W "0, [%1]" : "=&r"(old) : "r"(addr) : "memory");       \
    if (!next(old, val)) { asm volatile("clrex"); break; }                                \
    asm volatile("stlxr" SUF " %w0, %" W "1, [%2]" : "=&r"(fail) : "r"(val), "r"(addr)    \
                 : "memory");                                                             \
  } while (fail)

template <class F>
inline uint64_t rmw(uint64_t addr, unsigned size, F next) {
  uint64_t old = 0, val = 0;
  uint32_t fail = 0;
  asm volatile("dmb ish" ::: "memory");
  switch (size) {
    case 0: IDROID_RMW("b", "w"); old &= 0xff; break;
    case 1: IDROID_RMW("h", "w"); old &= 0xffff; break;
    case 2: IDROID_RMW("", "w"); old &= 0xffffffffu; break;
    default: IDROID_RMW("", "x"); break;
  }
  asm volatile("dmb ish" ::: "memory");
  return old;
}
#undef IDROID_RMW

inline uint64_t truncate(uint64_t v, unsigned size) {
  return size == 3 ? v : v & ((1ull << (8u << size)) - 1);
}
inline int64_t sign(uint64_t v, unsigned size) {
  const unsigned s = 64 - (8u << size);
  return static_cast<int64_t>(v << s) >> s;
}

// Returns false (nothing changed) if insn is not an LSE instruction this handles.
// `ok(addr, bytes)` says whether the guest may be given that access.
template <class Regs, class Ok>
inline bool emulate(uint32_t insn, Regs* x, uint64_t sp, Ok ok) {
  const unsigned rs = (insn >> 16) & 31, rn = (insn >> 5) & 31, rt = insn & 31;
  const unsigned size = insn >> 30;
  const bool cas = (insn & 0x3fa07c00u) == 0x08a07c00u;
  const bool casp = (insn & 0xbfa07c00u) == 0x08207c00u;
  const unsigned op = (insn >> 12) & 15;  // o3:opc
  const bool ld = (insn & 0x3f200c00u) == 0x38200000u && op <= 8;
  if (!cas && !casp && !ld) return false;
  if (rn == 31 && (sp & 15)) return false;
  const uint64_t addr = rn == 31 ? sp : x[rn];
  const unsigned pair_size = (insn & (1u << 30)) ? 3 : 2;
  const unsigned bytes = casp ? 2u << pair_size : 1u << size;
  if ((addr & (bytes - 1)) || !ok(addr, bytes)) return false;
  auto reg = [&](unsigned r) -> uint64_t { return r == 31 ? 0 : x[r]; };

  if (casp) {
    if ((rs & 1) || (rt & 1)) return false;
    uint64_t lo = 0, hi = 0;
    const uint64_t want_lo = truncate(reg(rs), pair_size), want_hi = truncate(reg(rs + 1), pair_size);
    const uint64_t new_lo = reg(rt), new_hi = reg(rt + 1);
    uint32_t fail = 0;
    asm volatile("dmb ish" ::: "memory");
    do {
      if (pair_size == 3)
        asm volatile("ldaxp %0, %1, [%2]" : "=&r"(lo), "=&r"(hi) : "r"(addr) : "memory");
      else
        asm volatile("ldaxp %w0, %w1, [%2]" : "=&r"(lo), "=&r"(hi) : "r"(addr) : "memory");
      lo = truncate(lo, pair_size);
      hi = truncate(hi, pair_size);
      const bool match = lo == want_lo && hi == want_hi;
      // On a mismatch the old pair is stored back, which proves the pair was read atomically.
      const uint64_t a = match ? new_lo : lo, b = match ? new_hi : hi;
      if (pair_size == 3)
        asm volatile("stlxp %w0, %1, %2, [%3]" : "=&r"(fail) : "r"(a), "r"(b), "r"(addr) : "memory");
      else
        asm volatile("stlxp %w0, %w1, %w2, [%3]" : "=&r"(fail) : "r"(a), "r"(b), "r"(addr) : "memory");
    } while (fail);
    asm volatile("dmb ish" ::: "memory");
    if (rs != 31) x[rs] = lo;
    if (rs + 1 != 31) x[rs + 1] = hi;
    return true;
  }

  const uint64_t arg = truncate(reg(rs), size);
  if (cas) {
    const uint64_t desired = reg(rt);
    const uint64_t old = rmw(addr, size, [&](uint64_t cur, uint64_t& out) {
      out = desired;
      return truncate(cur, size) == arg;
    });
    if (rs != 31) x[rs] = old;
    return true;
  }
  const uint64_t old = rmw(addr, size, [&](uint64_t cur, uint64_t& out) {
    cur = truncate(cur, size);
    switch (op) {
      case 0: out = cur + arg; break;
      case 1: out = cur & ~arg; break;
      case 2: out = cur ^ arg; break;
      case 3: out = cur | arg; break;
      case 4: out = sign(cur, size) > sign(arg, size) ? cur : arg; break;
      case 5: out = sign(cur, size) < sign(arg, size) ? cur : arg; break;
      case 6: out = cur > arg ? cur : arg; break;
      case 7: out = cur < arg ? cur : arg; break;
      default: out = arg; break;  // SWP
    }
    return true;
  });
  if (rt != 31) x[rt] = old;
  return true;
}

}  // namespace idroid::lse
