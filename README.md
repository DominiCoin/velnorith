# Velnorith

**Experimental, standalone CPU-oriented Proof-of-Work research implementation. Not production-ready or activated in any blockchain.**

This repository contains **only the independent hashing engine**, its required local Argon2 reference sources, CMake build definitions, a minimal CLI and reproducibility tests. It deliberately omits cryptocurrency nodes, forks, wallet code, blockchain integration experiments, old prototype versions, VPS-specific scripts and build artifacts.

## Versions and scope

- **PoW algorithm core:** v0.8.22 (the preserved experimental implementation).
- **Native hash API:** v0.8.35.
- **80-byte header framing and laboratory target checks:** v0.8.36.
- **Source origin:** the standalone files packaged with the v0.8.44.2 research archive. v0.8.44.2 was an *integration/build experiment*, not a new hashing algorithm revision.

This is not a standalone miner, a consensus-ready implementation, or proof of resistance to GPU/ASIC hardware.

## Requirements (Ubuntu / Debian)

```bash
sudo apt update
sudo apt install -y build-essential cmake libssl-dev
```

The Argon2 sources are vendored and compiled locally; no external Argon2 package is required. No dependency is downloaded automatically during CMake configuration.

## Build and test

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
./build/velnorith-cli example
```

Expected CLI output:

```text
8 MiB raw hash: d7295e70fd54ed0961d8de7f4232c6eed61419ec20fc1d7752607e1505f0d053
16 MiB raw hash: 97c68718d8f2bff9d253bed2842f9ed82a5cff5c5a6a84a52cc8b9ea52780fae
```

Run a hash for a serialized 80-byte header (160 hex characters):

```bash
./build/velnorith-cli hash 8 00000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f80b41d67ffff7f2040302010
```

`velnorith-cli verify` performs **laboratory-only** compact-target checks. Its target rules are **not** any deployed blockchain consensus policy.

## Layout

```text
include/             Public C API headers
src/                 Velnorith PoW engine and local Argon2 observer
third_party/argon2/  Bundled Argon2 reference source and upstream license
tools/               Minimal CLI
tests/               Known-vector tests
CMakeLists.txt       Standalone library, CLI and tests build
LICENSE              License for the original Velnorith packaging/code
```

## Security and research status

- Only the local deterministic vectors bundled with this release have been checked. The vectors are **not mainnet consensus vectors**.
- CPU suitability, GPU/ASIC resistance, energy efficiency and security against time-memory trade-off attacks have **not** been independently established.
- Independent cryptanalysis, platform-independent results, detailed specification and chain-level consensus/regtest tests would be required before deploying as consensus PoW.
- Do not use this as a drop-in replacement for a blockchain `GetPOWHash` implementation.

## Licenses and provenance

The top-level `LICENSE` is retained from the source archive. The third-party Argon2 files retain their **own** `third_party/argon2/LICENSE` (Apache 2.0 / CC0 terms indicated in the upstream sources). `src/argon2_core_observed.c` is a modified local version of Argon2 reference `core.c` that observes memory before release; preserve its original copyright and license statements. This public cut preserves source files from the original v0.8.44.2 archive rather than rewriting the hashing engine.

Before accepting outside contributions, verify contributor rights and the full license provenance of all incorporated source code.
