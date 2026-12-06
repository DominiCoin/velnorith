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
   Hay que ejecutar `ctest` una vez en Linux antes de fusionar.

## Qué cambia esta rama

- `tests/test_targets.cpp` + 3 líneas en `CMakeLists.txt`: casos límite del objetivo compacto (exponente 3, objetivo 0x1d00ffff, forma no canónica,
  objetivo cero, bit de signo, desbordamiento) y de la comparación (igual, +1, menor, mayor, nulos). El test actual solo usa `0x207fffff`,
  que casi siempre se cumple, y comprobaba el resultado "ok" por azar del hash.
- `.gitignore` (faltaba): `build/`.
- `COMPILAR-UBUNTU.md`: sin el marcador `TU-USUARIO`.
- `tools/independent_check.py`: la comprobación independiente.
- `SHA256SUMS` regenerado para los archivos de esta rama.

## Observaciones que NO se aplicaron (decisiones del autor)

**Diseño**
- Argon2d con 1 pasada y solo 8 o 16 MiB cabe en la caché de un procesador; un ASIC con esa SRAM costaría poco, y los GPU ya minan monedas Argon2d
  de memoria modesta. Con t=1 existen además ataques de compromiso tiempo-memoria. Como referencia, RandomX usa 256 MiB a 2 GiB.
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
