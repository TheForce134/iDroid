// SPDX-License-Identifier: GPL-3.0-or-later
// Learns which shared-cache instructions keep trapping, so that the next start of iOS can
// send them to trampolines. Traps append records to .idroid-hot-new; launchd (pid 1) folds
// them into .idroid-hot, which stays unchanged for the rest of that boot.
#pragma once
#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <vector>

namespace idroid::hot_learn {

struct Rec { uint64_t pc; uint32_t insn, pad; };
constexpr int kSlots = 1 << 15, kHits = 8, kMaxSites = 12000;
inline char g_new_path[1024];
inline uint64_t g_pc[kSlots];
inline uint32_t g_n[kSlots];

// Called from the trap handler: only atomics, open, write and close.
inline void note(uint64_t pc, uint32_t insn) {
  if (!g_new_path[0] || pc < 0x180000000ull || pc >= 0x300000000ull) return;
  for (unsigned p = 0; p < 8; ++p) {
    const unsigned s = (static_cast<unsigned>(pc >> 2) * 2654435761u + p) & (kSlots - 1);
    uint64_t have = 0;
    if (!__atomic_compare_exchange_n(&g_pc[s], &have, pc, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED) && have != pc)
      continue;
    if (__atomic_add_fetch(&g_n[s], 1, __ATOMIC_RELAXED) != kHits) return;
    const Rec r{pc, insn, 0};
    const int fd = open(g_new_path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return;
    if (write(fd, &r, sizeof r) != static_cast<ssize_t>(sizeof r)) { /* a lost record is relearned */ }
    close(fd);
    return;
  }
}

inline void read_into(const char* path, std::vector<Rec>& out) {
  const int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return;
  Rec r;
  while (out.size() < 200000 && read(fd, &r, sizeof r) == static_cast<ssize_t>(sizeof r)) out.push_back(r);
  close(fd);
}

// The sites to patch in this process, in address order; also turns recording on.
inline std::vector<Rec> load(const char* dir, bool fold) {
  std::vector<Rec> v;
  if (!dir) return v;
  char now[1024];
  snprintf(now, sizeof now, "%s/.idroid-hot", dir);
  snprintf(g_new_path, sizeof g_new_path, "%s/.idroid-hot-new", dir);
  read_into(now, v);
  if (fold) read_into(g_new_path, v);
  std::stable_sort(v.begin(), v.end(), [](const Rec& a, const Rec& b) { return a.pc < b.pc; });
  v.erase(std::unique(v.begin(), v.end(), [](const Rec& a, const Rec& b) { return a.pc == b.pc; }), v.end());
  if (v.size() > kMaxSites) v.resize(kMaxSites);
  if (fold) {
    char tmp[1024];
    snprintf(tmp, sizeof tmp, "%s.tmp", now);
    const int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0) {
      const ssize_t len = static_cast<ssize_t>(v.size() * sizeof(Rec));
      const bool ok = write(fd, v.data(), len) == len;
      close(fd);
      if (ok && rename(tmp, now) == 0) unlink(g_new_path);
    }
  }
  return v;
}

}  // namespace idroid::hot_learn
