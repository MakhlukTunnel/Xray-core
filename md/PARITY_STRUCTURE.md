# Audit struktur file baseline

Baseline: `/root/Xray-core` commit `4d0bfb4d0d543f9efa4efcc5301d715c5c6ec768`.

Ini inventaris keberadaan file dan hash konten. **Bukan bukti parity implementasi, flow atau test.**
File Go dipetakan ke `.rs` pada path yang sama; `.proto` tetap `.proto`.
`go.mod`/`go.sum` dipetakan eksplisit ke manifest/lock Rust. Tidak ada alias fuzzy.

| Jenis baseline | Target wajib | Ada padanan path | Belum ada |
| --- | ---: | ---: | ---: |
| go_source | 651 | 651 | 0 |
| go_test | 254 | 254 | 0 |
| generated_go | 83 | 83 | 0 |
| protobuf_schema | 77 | 77 | 0 |
| other | 32 | 32 | 0 |

File pada enam direktori pengecualian: 98.
File campuran di luar direktori tersebut tetap wajib; contohnya konfigurasi Shadowsocks biasa/2022.
Semua platform/build tag baseline dihitung. File yang ada belum diperiksa apakah benar dimuat compiler.
Data setiap file beserta SHA-256 ada di [PARITY_STRUCTURE.json](PARITY_STRUCTURE.json).

## Kelompok dengan padanan yang belum ada

| Kelompok | File belum ada |
| --- | ---: |

## Reproduksi

```sh
python3 testing/parity/structure.py
python3 testing/parity/structure.py --check --verify-schemas
```

Generator membaca checkout referensi tanpa menulisnya. Perbarui artefak setelah perubahan file target;
`--check` membandingkan hasil lengkap, termasuk hash, sehingga artefak lama tidak menjadi bukti keadaan terbaru.
Daftar pengecualian dan empat baseline tetap mengikuti [REFERENCE_BASELINES.md](REFERENCE_BASELINES.md).
