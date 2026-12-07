// Edge cases of the laboratory target functions (compact encoding and comparison).
// They do not call Argon2: they run in milliseconds. The expected values were checked with an independent
// port of velnorith_v0836_target / velnorith_v0836_compare.
#include "velnorith_v0836.h"
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <vector>

static void check(bool ok, const char* what) {
 if (!ok) { std::cerr << "FAIL: " << what << "\n"; std::exit(1); }
}

// bits must be accepted and the target must have exactly these bytes (little-endian index -> value), all others 0
static void accepted(uint32_t bits, const std::vector<std::pair<unsigned, uint8_t>>& expected, const char* what) {
 uint8_t t[32];
 check(velnorith_v0836_target(bits, t) == 0, what);
 uint8_t want[32] = {0};
 for (auto& e : expected) want[e.first] = e.second;
 check(std::memcmp(t, want, 32) == 0, what);
}

static void refused(uint32_t bits, const char* what) {
 uint8_t t[32];
 check(velnorith_v0836_target(bits, t) < 0, what);
}

int main() {
 // valid targets
 accepted(0x207fffff, {{29, 0xff}, {30, 0xff}, {31, 0x7f}}, "0x207fffff (the easy lab target)");
 accepted(0x1d00ffff, {{26, 0xff}, {27, 0xff}}, "0x1d00ffff (the bitcoin genesis target)");
 accepted(0x03123456, {{0, 0x56}, {1, 0x34}, {2, 0x12}}, "exponent 3 (no shift)");
 accepted(0x20010000, {{31, 0x01}}, "smallest top byte at the end of the 32 bytes");

 // refused: not canonical, zero, sign bit, overflow
 refused(0x02123456, "exponent 2 with a mantissa that loses its low byte (not canonical)");
 refused(0x01003456, "exponent 1 that shifts everything away (zero target)");
 refused(0x20000001, "mantissa 1 at exponent 32 (not canonical: the canonical form is 0x1e010000)");
 refused(0x21010000, "one byte beyond 256 bits");
 refused(0x23010000, "exponent 35");
 refused(0x1d80ffff, "sign bit");
 refused(0x00000000, "zero bits");
 refused(0x1d000000, "zero mantissa");
 check(velnorith_v0836_target(0x207fffff, nullptr) < 0, "null target pointer");

 // comparison: digest <= target, both read as little-endian 256-bit integers
 uint8_t target[32];
 check(velnorith_v0836_target(0x207fffff, target) == 0, "target for the comparison");

 uint8_t digest[32];
 std::memcpy(digest, target, 32);
 check(velnorith_v0836_compare(digest, target) == 1, "digest == target is a success");

 digest[0] = 1; // one more in the lowest byte
 check(velnorith_v0836_compare(digest, target) == 0, "target + 1 is a failure");

 std::memcpy(digest, target, 32);
 digest[31] = 0x7e;
 check(velnorith_v0836_compare(digest, target) == 1, "a smaller top byte is a success");
 digest[31] = 0x80;
 check(velnorith_v0836_compare(digest, target) == 0, "a bigger top byte is a failure");

 std::memset(digest, 0, 32);
 check(velnorith_v0836_compare(digest, target) == 1, "zero digest is a success");
 std::memset(digest, 0xff, 32);
 check(velnorith_v0836_compare(digest, target) == 0, "all-ones digest is a failure");

 check(velnorith_v0836_compare(nullptr, target) < 0, "null digest");
 check(velnorith_v0836_compare(digest, nullptr) < 0, "null target");

 std::cout << "PASS: compact target edge cases; digest/target comparison\n";
 return 0;
}
