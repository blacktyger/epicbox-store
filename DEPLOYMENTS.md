# Deployments

Each row is one install of `m6po5-ayaaa-aaaag-azikq-cai`. The module hash is the SHA-256 of the
Wasm, as `./build.sh` prints it for that commit and as the canister reports it
(`icp canister status`, or `module_hash` from the ICP dashboard API).

| Date (UTC) | Commit | Module hash | Mode |
|---|---|---|---|
| 2026-11-11 | `6b9319a` | `e12f1699074392f81208e01386563e377fb6b2c5cabc73ce88a7338add59b477` | upgrade, state kept |
| 2026-11-11 | `24d14dd` | `dd7c399f895635451d17581a24c3964064446135c68af49c2a679b316f0dd196` | upgrade, state kept |
| 2026-11-26 | `ad7d370` | `be816e15d1943836bd005e09ae09d91b3967ce5bf9f78af9a84da0345d9da4ec` | upgrade, state kept |
| 2026-11-26 | `9d9f796` | `499607cbfd74bec443afa41a2b5e8353227bd6c867c8997ec77e5723424c74a4` | upgrade, heap state migrated to stable memory; snapshot `00000000000000000000000000c0ca150101` of the `ad7d370` state taken first, as this layout cannot be downgraded |
| 2026-11-26 | `fe1ca56` | `37175f4fb08671305b76e5e13bca836c2c958a7f01b8847f998a708b4bb1527d` | upgrade, state kept; the sweep timer runs hourly instead of every minute. The first attempt was refused for want of cycles (an install needs about 390 B in the canister); topped up 20 B and retried |
| 2026-11-26 | `de1448c` | `683aa03edecaaedd457211b782f2d68342e997bf0393b9067a4e55cba68519ca` | upgrade, state kept; the front-end API (`fe_*`) for Epicmail and `caller_counts`; snapshot `00000000000000010000000000c0ca150101` of the `fe1ca56` state taken first. The snapshot doubled the memory, so the first attempt was refused; topped up 2 x 40 B and retried |

Installs before 2026-11-11 were development builds made on Windows. They are not reproducible from
this repository and are not listed.
