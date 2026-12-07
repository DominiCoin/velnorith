# Compilar Velnorith en Ubuntu

```bash
sudo apt update
sudo apt install -y build-essential cmake libssl-dev

git clone https://github.com/DominiCoin/velnorith.git
cd velnorith
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
./build/velnorith-cli example
```

Se generan `build/libvelnorith.so`, `build/velnorith-cli`, `build/velnorith-tests` y `build/velnorith-target-tests`.
La librería y sus hashes son experimentales; no constituyen una integración de consenso lista para producción.
