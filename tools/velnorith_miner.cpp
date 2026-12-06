// Laboratory nonce search and benchmark for Velnorith. NOT a pool miner and NOT consensus code.
// It only uses the public lab API (include/velnorith_v0836.h): pack, hash80, target, compare, verify.
//
//   velnorith-miner bench [8|16] [max_threads] [seconds]
//       hashes per second for 1, 2, 4 ... max_threads threads (default: 8 MiB, all cores, 5 s each) and the scaling against 1 thread
//   velnorith-miner mine <8|16> <bits_hex> [threads] [max_seconds]
//       looks for a nonce whose hash meets the compact target <bits_hex> (example: 207fffff is easy, 2000ffff about 1 in 128),
//       checks it again with velnorith_v0836_verify and prints the 80-byte header that "velnorith-cli verify" accepts.
//       Exit code 0 = found and verified, 1 = not found in time, 2 = bad use, 3 = error.
#include "velnorith_v0836.h"
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {

using Header = std::array<std::uint8_t, 80>;
using Clock = std::chrono::steady_clock;

void put32le(std::uint8_t* p, std::uint32_t v) {
 for (unsigned i = 0; i < 4; ++i) p[i] = static_cast<std::uint8_t>(v >> (8U * i));
}

// The same fixed header as the tests and the CLI "example" (prev = 0..31, merkle = 32..63), with the asked bits and nonce 0.
Header sample_header(std::uint32_t bits) {
 Header h{};
 std::uint8_t prev[32], merkle[32];
 for (unsigned i = 0; i < 32; ++i) { prev[i] = static_cast<std::uint8_t>(i); merkle[i] = static_cast<std::uint8_t>(i + 32); }
 velnorith_v0836_pack(0x20000000, prev, merkle, 0x671db480U, bits, 0, h.data());
 return h;
}

void print_hex(const std::uint8_t* p, std::size_t n) {
 for (std::size_t i = 0; i < n; ++i) std::printf("%02x", static_cast<unsigned>(p[i]));
 std::puts("");
}

bool parse_uint(const char* text, unsigned base, unsigned long& out) {
 try {
  std::size_t used = 0;
  out = std::stoul(text, &used, base);
  return used == std::strlen(text);
 } catch (...) {
  return false;
 }
}

void usage(const char* exe) {
 std::cerr << "Velnorith lab miner / benchmark\n"
           << "Use:\n " << exe << " bench [8|16] [max_threads] [seconds]\n "
           << exe << " mine <8|16> <bits_hex> [threads] [max_seconds]\n";
}

// Hashes per second with this number of threads (every thread hashes its own nonces; nothing is shared but the stop flag).
bool bench_threads(unsigned mib, unsigned threads, double seconds, double& rate) {
 std::atomic<bool> stop{false};
 std::atomic<bool> failed{false};
 std::vector<std::uint64_t> counts(threads, 0);
 std::vector<std::thread> pool;
 const Header base = sample_header(0x207fffff);
 const auto begin = Clock::now();
 for (unsigned t = 0; t < threads; ++t) {
  pool.emplace_back([&, t, threads, mib]() {
   Header h = base;
   std::uint8_t out[32];
   std::uint32_t nonce = t;
   std::uint64_t n = 0;
   while (!stop.load(std::memory_order_relaxed)) {
    put32le(h.data() + 76, nonce);
    if (velnorith_v0836_hash80(h.data(), mib, out) != 0) { failed = true; stop = true; break; }
    nonce += threads;
    ++n;
   }
   counts[t] = n;
  });
 }
 std::this_thread::sleep_for(std::chrono::milliseconds(static_cast<long long>(seconds * 1000.0)));
 stop = true;
 for (auto& th : pool) th.join();
 const double elapsed = std::chrono::duration<double>(Clock::now() - begin).count();
 if (failed) return false;
 std::uint64_t total = 0;
 for (auto c : counts) total += c;
 rate = static_cast<double>(total) / elapsed;
 return true;
}

int run_bench(unsigned mib, unsigned max_threads, double seconds) {
 std::vector<unsigned> steps;
 for (unsigned t = 1; t < max_threads; t *= 2) steps.push_back(t);
 steps.push_back(max_threads);
 std::printf("Velnorith lab benchmark: %u MiB per hash, %.1f s per line\n", mib, seconds);
 std::printf("%8s %12s %14s %9s\n", "threads", "hashes/s", "per thread", "scaling");
 double one = 0.0;
 for (unsigned t : steps) {
  double rate = 0.0;
  if (!bench_threads(mib, t, seconds, rate)) { std::cerr << "hash failed\n"; return 3; }
  if (t == 1) one = rate;
  std::printf("%8u %12.1f %14.1f %8.2fx\n", t, rate, rate / t, one > 0.0 ? rate / one : 0.0);
  std::fflush(stdout);
 }
 return 0;
}

int run_mine(unsigned mib, std::uint32_t bits, unsigned threads, double max_seconds) {
 std::uint8_t target[32];
 if (velnorith_v0836_target(bits, target) != 0) { std::cerr << "bits are not a valid lab target\n"; return 2; }

 const Header base = sample_header(bits);
 std::atomic<bool> found{false};
 std::atomic<bool> failed{false};
 std::atomic<std::uint32_t> found_nonce{0};
 std::atomic<std::uint64_t> tried{0};
 std::vector<std::thread> pool;
 const auto begin = Clock::now();
 const auto deadline = begin + std::chrono::milliseconds(static_cast<long long>(max_seconds * 1000.0));

 for (unsigned t = 0; t < threads; ++t) {
  pool.emplace_back([&, t, threads, mib]() {
   Header h = base;
   std::uint8_t out[32];
   std::uint32_t nonce = t;
   while (!found.load() && !failed.load() && Clock::now() < deadline) {
    put32le(h.data() + 76, nonce);
    if (velnorith_v0836_hash80(h.data(), mib, out) != 0) { failed = true; break; }
    tried.fetch_add(1);
    if (velnorith_v0836_compare(out, target) == 1) {
     bool expected = false;
     if (found.compare_exchange_strong(expected, true)) found_nonce = nonce;
     break;
    }
    const std::uint32_t next = nonce + threads;
    if (next < nonce) break; // the 32-bit nonce space of this thread is over
    nonce = next;
   }
  });
 }
 for (auto& th : pool) th.join();
 const double elapsed = std::chrono::duration<double>(Clock::now() - begin).count();

 if (failed) { std::cerr << "hash failed\n"; return 3; }
 std::printf("%llu hashes in %.1f s (%.1f hashes/s, %u threads)\n",
             static_cast<unsigned long long>(tried.load()), elapsed, static_cast<double>(tried.load()) / elapsed, threads);
 if (!found) { std::puts("no nonce found in time"); return 1; }

 Header h = base;
 put32le(h.data() + 76, found_nonce.load());
 std::uint8_t digest[32];
 if (velnorith_v0836_hash80(h.data(), mib, digest) != 0) { std::cerr << "hash failed\n"; return 3; }
 if (velnorith_v0836_verify(h.data(), mib) != 1) { std::cerr << "ERROR: the found nonce does not verify\n"; return 3; }
 std::printf("nonce %u (0x%08x) meets the target 0x%08x\nhash   ", found_nonce.load(), found_nonce.load(), bits);
 print_hex(digest, 32);
 std::printf("header ");
 print_hex(h.data(), 80);
 std::printf("check it with: velnorith-cli verify %u <header above>\n", mib);
 return 0;
}

} // namespace

int main(int argc, char** argv) {
 if (argc < 2) { usage(argv[0]); return 2; }
 const std::string command = argv[1];
 unsigned long v = 0;

 if (command == "bench") {
  unsigned mib = 8;
  unsigned max_threads = std::thread::hardware_concurrency();
  double seconds = 5.0;
  if (max_threads == 0) max_threads = 1;
  if (argc > 2) { if (!parse_uint(argv[2], 10, v) || (v != 8 && v != 16)) { usage(argv[0]); return 2; } mib = static_cast<unsigned>(v); }
  if (argc > 3) { if (!parse_uint(argv[3], 10, v) || v < 1 || v > 256) { usage(argv[0]); return 2; } max_threads = static_cast<unsigned>(v); }
  if (argc > 4) { if (!parse_uint(argv[4], 10, v) || v < 1 || v > 3600) { usage(argv[0]); return 2; } seconds = static_cast<double>(v); }
  return run_bench(mib, max_threads, seconds);
 }

 if (command == "mine") {
  if (argc < 4) { usage(argv[0]); return 2; }
  if (!parse_uint(argv[2], 10, v) || (v != 8 && v != 16)) { usage(argv[0]); return 2; }
  const unsigned mib = static_cast<unsigned>(v);
  if (!parse_uint(argv[3], 16, v) || v > 0xffffffffUL) { usage(argv[0]); return 2; }
  const std::uint32_t bits = static_cast<std::uint32_t>(v);
  unsigned threads = std::thread::hardware_concurrency();
  double max_seconds = 600.0;
  if (threads == 0) threads = 1;
  if (argc > 4) { if (!parse_uint(argv[4], 10, v) || v < 1 || v > 256) { usage(argv[0]); return 2; } threads = static_cast<unsigned>(v); }
  if (argc > 5) { if (!parse_uint(argv[5], 10, v) || v < 1 || v > 86400) { usage(argv[0]); return 2; } max_seconds = static_cast<double>(v); }
  return run_mine(mib, bits, threads, max_seconds);
 }

 usage(argv[0]);
 return 2;
}
