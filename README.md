# IFS Trace

When a Pi 4 camera stops working after an image upgrade, which file should the integrator check first? IFS Trace follows the application's startup argument into QNX 8 partition declarations and reports the source lines that explain a mismatch.

**Version 1.0.0 · Developer Tooling & Host Tools.** Runs on the development host with Python 3.10 or later and its standard library. Tested on Windows with CPython 3.12.10. Inputs target QNX SDP 8.0, including Raspberry Pi AArch64 image recipes and x86_64 QEMU inventories. There is no build or dependency installation step.

## Reproduce the Pi 4 upgrade

Open a terminal in the extracted repository, in the directory containing this README. Run:

```powershell
python -B evidence/qnx-cti-upgrade/replay.py
```

The runner verifies the upstream file hashes and runs four ordinary CLI checks. Expect exit codes **0, 0, 1, 0**. Both upstream releases agree with their own startup scripts. An application that retains the old configuration path on the newer release triggers the third result. Look at old packaging line **5** and new packaging line **58**. The updated startup command selects the new path on line **29**. Open `retained-old-path.html` in the fresh folder printed by the runner and expand the evidence.

To check the real startup command against separate common and board fragments yourself, follow the [ten-minute Pi 4 codelab](docs/codelab.md). A [standalone HTML edition](docs/index.html) opens locally in a browser from the extracted repository.

## Replay the image checks offline

```powershell
python -B judge_replay.py
```

Expect eleven case results and 68 passing regression tests. The runner exits 0 after checking each CLI exit code, including expected failures. Open the printed `review.html` and choose **Blocking** or **Warnings**. Expand a finding to inspect its evidence and copy a suggested repair where available. Running a repair creates a sibling file. Each run writes JSON and HTML into a fresh `judge-runs` directory.

The compact QNX 8 examples reconstruct selected published facts with illustrative addresses. The independent Linux ELF controls include C sources and compiled bytes. The program reads ELF metadata without executing the inspected binary. An inventory alone cannot establish a provider's SONAME. For independent CI integration, `--require-app-config-evidence` gives a selected application check four outcomes: 0 verified, 1 blocking finding, 2 invalid input and 3 inconclusive evidence.

## Full publisher sources and a licensed SDK

From the repository root, `python -B prepare_finalist.py` optionally fetches and verifies the pinned public inputs. Then run `python -B judge_replay.py --official` with the cache available. The [published QNX debugging session](https://qnx.software/en/blog/2026/qnxe-ftbu-3) supplies the x86_64 dumpifs inventories and consumer dependency evidence. The [QNX Raspberry Pi 5 buildfile](https://github.com/qnx/bsp_raspberrypi-bcm2712-rpi5/blob/573dda1a1ca387551e5413eeb84db5a4721e5ce3/images/rpi5.build) supplies the mode and UID controls.

To build images yourself, activate an authorized QNX SDP 8.0 host environment with its x86_64 target files and run `python -B verify_sdk.py`. It builds the two examples with mkifs, captures dumpifs inventories and records image hashes under `sdk-runs`. This release was verified against source declarations and captured host-tool output. Native image construction and target boot on this machine remain unverified.

## Source and attribution

The [root MIT license](LICENSE) covers the IFS Trace implementation. The bundled QNX Pi 4 fragments have their own [Apache 2.0 license](evidence/qnx-cti-upgrade/upstream/LICENSE). See [input provenance and tool assistance](THIRD_PARTY_NOTICES.md).
