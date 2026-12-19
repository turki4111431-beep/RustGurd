# Performance and reproducibility

Run `cargo bench --bench scan --locked` from the source root. The benchmark creates temporary synthetic workloads and asserts expected findings and complete scans. It reports initialization time, median/minimum/maximum scan duration over five measured iterations after one warm-up, file counts and reused clean files.

| Workload | Files | Expected findings |
| --- | ---: | ---: |
| Synthetic Rust source | 1,000 | 10 |
| Same source with clean-file cache | 1,000 | 10 (990 clean files reusable) |
| Synthetic logs | 8 | 0 |

Record OS, CPU, RAM, filesystem, Rust version, commit, workload bytes and printed timings. Run on an idle machine and retain raw output. Compare tools only on equivalent scope and detection settings; report accuracy separately. No measured timing or comparative speed claim is available for this source candidate.
