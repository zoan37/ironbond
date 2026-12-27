# ChipFoundry Caravel `sky130B` Shuttle Submission Manifest

- **Project:** IronSE-05 Production Full-Vault ('IS05'): Gen-2 Zero-Global-Wire 16R IronCA-640 v3 + IronDOM-CycleNull + 40-XOR Column-Parity + Hamming(7,4) HD>=3 Vault FSM + 240-Cell Caterpillar ReRAM + 16-Cell Monotonic Wipe-Epoch + 59-FET 5V HV Periphery + Wishbone Bridge
- **Variant:** `se05` (`2,920 x 3,520 um` official Caravel `user_project_wrapper`, `sky130B`)
- **Packaged:** 2026-12-27 13:17:19 UTC
- **Source Run:** `/home/zoan/ironse04-exp/repo/caravel/runs/run_caravel_se05_v5`
- **GDSII Size:** `231.90 MB` raw -> `48.21 MB` gzipped (`gds/user_project_wrapper.gds.gz`)

## Official Foundry Signoff Gates (ALL STRICT ZERO-WAIVER PASS)

| Signoff Gate | Official Value | Status |
| :--- | :---: | :---: |
| Magic Full-Chip DRC (`magic__drc_error__count`) | `0` | PASS |
| KLayout `sky130B_mr.drc` (`klayout__drc_error__count`) | `0` | PASS |
| KLayout GDSII XOR (`design__xor_difference__count`) | `0` | PASS |
| Netgen Full-Chip LVS (`design__lvs_error__count`) | `0` | PASS |
| Power Grid (`8/8` domains, `PSM-0040`) | `0` | PASS |
| OpenROAD Detailed Route DRC (`route__drc_errors`) | `0` | PASS |
| 9-Corner Setup STA (`timing__setup__wns`) | `0` | PASS |
| 9-Corner Hold STA (`timing__hold__wns`) | `0` | PASS |
| 9-Corner Max-Cap / Max-Fanout | `0` / `0` | PASS |

## Packaged Deliverables (`SHA256SUMS.txt`)

| File | Size | SHA-256 (prefix) |
| :--- | ---: | :--- |
| `def/user_project_wrapper.def` | `908,492` B | `bf926f36f955dc03...` |
| `gds/user_project_wrapper.gds.gz` | `50,551,413` B | `4746c10f69bbe4b9...` |
| `lef/user_project_wrapper.lef` | `210,623` B | `436b287f92d62c17...` |
| `sdc/user_project_wrapper.sdc` | `151,929` B | `63d562c94d8973cc...` |
| `signoff/metrics.json` | `18,546` B | `36a1d6270be718f8...` |
| `spef/max/user_project_wrapper.max.spef` | `514,636` B | `4a7fac862a6a1cea...` |
| `spef/min/user_project_wrapper.min.spef` | `480,328` B | `cf585038c9c5bfa6...` |
| `spef/nom/user_project_wrapper.nom.spef` | `492,242` B | `d38d2c32c8a0829a...` |
| `spi/lvs/user_project_wrapper.spice` | `28,138` B | `3cf3a837a9dd9ce4...` |
| `verilog/gl/user_project_wrapper.nl.v` | `14,627` B | `75cb769f9946e088...` |
| `verilog/gl/user_project_wrapper.v` | `14,935` B | `73da5fc288e93399...` |
| `verilog/rtl/ironse05_caravel_bridge.v` | `6,808` B | `fbb724145f1b3cc5...` |
| `verilog/rtl/user_defines.v` | `4,730` B | `2f695cb4f8800ae5...` |
| `verilog/rtl/user_project_wrapper.v` | `6,709` B | `28f874aa0afc45a2...` |
