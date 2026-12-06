# Revisión externa del laboratorio (rama `revision-lab-sin-cambios-de-algoritmo`)

Esta rama **no toca el algoritmo ni nada de `src/` o `include/`**. Solo añade comprobaciones y arregla detalles del repositorio.
El autor decide si la fusiona o no.

## Qué se comprobó

1. **Los vectores del test son reproducibles de forma independiente.** `tools/independent_check.py` es una reimplementación
   en Python puro (Argon2d v1.3 con t=1, p=1; la VM; el SHA-256 final) escrita solo leyendo el código C, sin ejecutar nada del repositorio.
   Resultado: **10 de 10 hashes idénticos** a los escritos en `tests/test_vectors.cpp` (8 MiB y 16 MiB, 4 nonces cada uno,
   más los 2 de `bytes(range(80))`). Esto confirma además que `argon2_core_observed.c` calcula Argon2d estándar
   (solo se añade la llamada al observador antes de liberar la memoria) y que el algoritmo está descrito sin ambigüedad por el código.
   Límite: la implementación independiente demuestra que el código hace lo que dice el código, no que la construcción sea segura.
2. **`SHA256SUMS` coincidía** con los archivos publicados, salvo `.gitignore`, que figuraba en la lista pero no estaba en el repositorio.
3. **El código C no se compiló ni se ejecutó en esta revisión.** `tests/test_targets.cpp` (nuevo) no está compilado:
   sus valores esperados se comprobaron con un port independiente de `velnorith_v0836_target` y `velnorith_v0836_compare`.
   Lo mismo vale para `tools/velnorith_miner.cpp` (ver más abajo). Hay que ejecutar `ctest` una vez en Linux antes de fusionar.

## Qué cambia esta rama

- `tests/test_targets.cpp` + 3 líneas en `CMakeLists.txt`: casos límite del objetivo compacto (exponente 3, objetivo 0x1d00ffff, forma no canónica,
  objetivo cero, bit de signo, desbordamiento) y de la comparación (igual, +1, menor, mayor, nulos). El test actual solo usa `0x207fffff`,
  que casi siempre se cumple, y comprobaba el resultado "ok" por azar del hash.
- `.gitignore` (faltaba): `build/`.
- `COMPILAR-UBUNTU.md`: sin el marcador `TU-USUARIO`.
- `tools/independent_check.py`: la comprobación independiente.
- `SHA256SUMS` regenerado para los archivos de esta rama.

## Segunda entrega: lo que estaba "pendiente"

- **Compromiso tiempo-memoria (`tools/tmto_simulation.py`, ejecutado en esta revisión, 8 MiB).** Con las dependencias reales de bloques de un hash y las
  lecturas reales de la VM, se simuló un atacante que guarda solo una parte de los bloques y recalcula el resto (cada bloque necesita el anterior y
  su referencia). Resultado: guardar 1/2 de los bloques cuesta entre 1,5x y 2,1x de tiempo (memoria x tiempo entre 1,05 y 1,29); guardar 1/4 cuesta
  35x a 92x. **Ninguna estrategia simple mejora memoria x tiempo (el mejor valor es 1,00: guardarlo todo).** Límites: solo estrategias simples (puntos
  de control uniformes y ventana de los últimos bloques), un solo hash de 8 MiB, y la caché temporal cuenta como memoria. Esto no descarta ataques más
  inteligentes de la literatura ni demuestra resistencia a GPU/ASIC: el problema de fondo sigue siendo el tamaño absoluto (8-16 MiB caben en SRAM).
- **Búsqueda de nonces y benchmark (`tools/velnorith_miner.cpp`, NO compilado ni ejecutado en esta revisión: no había compilador).**
  `velnorith-miner bench [8|16] [hilos] [segundos]` mide hashes/s y escalado por número de hilos (valida o refuta la "optimización multihilo");
  `velnorith-miner mine <8|16> <bits_hex> [hilos] [segundos]` busca un nonce, lo vuelve a comprobar con `velnorith_v0836_verify` e imprime la cabecera
  para `velnorith-cli verify`. Usa solo la API del laboratorio. `ctest` incluye `velnorith-miner-smoke` (objetivo fácil `207fffff`).
- **Sin hacer (necesita otra cosa):** validación de consenso (integrar en un demonio y probar en testnet) y auditoría criptográfica independiente.

## Observaciones que NO se aplicaron (decisiones del autor)

**Diseño**
- Argon2d con 1 pasada y solo 8 o 16 MiB cabe en la caché de un procesador; un ASIC con esa SRAM costaría poco, y los GPU ya minan monedas Argon2d
  de memoria modesta. Como referencia, RandomX usa 256 MiB a 2 GiB. El tamaño absoluto es el problema, no el compromiso tiempo-memoria
  (ver la simulación más abajo).
- La VM (1024 instrucciones, 64 lecturas finales) pesa en torno al 3 % del trabajo total (medido en la versión Python; el orden de magnitud es
  el mismo en C) y solo **lee** una memoria ya terminada: añade casi nada de resistencia a hardware especializado.

**Código**
- `writes` y `read_after_write` (en `vm_previous_d_audit.c`) nunca se incrementan: la comprobación `if (writes || reads) return -6;`
  de `velnorith_v0835.c` no puede fallar nunca.
- El código de auditoría (`audit_states`, `audit_target`, `audit_mask`, funciones `get_trace`, `get_states`, ...) está dentro del camino
  del hash y se exporta desde la biblioteca; conviene separarlo del cálculo del PoW.
- `argon2_core_observed.c` define símbolos globales (`finalize`, `clear_internal_memory`, `secure_wipe_memory`, `FLAG_clear_internal_memory`)
  y `argon2d_hash_raw` dentro de una biblioteca compartida: pueden chocar con una `libargon2` del sistema en el mismo proceso.
  El observador se llama en **cada** `finalize` y `velnorith_v082_get` exige `calls == 1`: estado global frágil.
- `__thread` y `__uint128_t` limitan el código a GCC/Clang; depender de `EVP_blake2s256` de OpenSSL hace que el consenso dependa de la versión de OpenSSL.
- Versiones mezcladas (0.8.22, 0.8.35, 0.8.36, 0.8.44, nombres `v0712`, `v0813`...) en un mismo código.
