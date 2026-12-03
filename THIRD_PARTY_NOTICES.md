# Input provenance

The IFS Trace parser, policies, report, exercises, tests and replay tools were developed for this project. The root LICENSE applies to the original project material.

| Distributed input | Origin and scope |
| --- | --- |
| `evidence/qnx-cti-upgrade/upstream` | Seven unmodified snippets from the QNX-maintained Raspberry Pi 4 Custom Target Image project. The 8.0.2 and 8.0.3r1 snapshots use revisions [41488cc](https://gitlab.com/qnx/custom-target-image-builds/raspberry-pi-4-qnx-8.0/-/tree/41488ccf8645e2430ed6ef398cb251b8e96059ed) and [c0c2e0c](https://gitlab.com/qnx/custom-target-image-builds/raspberry-pi-4-qnx-8.0/-/tree/c0c2e0cee6ee640b8535ed04923510121fb8472b). Original file headers and the full [upstream license](evidence/qnx-cti-upgrade/upstream/LICENSE) accompany them. |
| `examples/finalist` | Independently prepared reduced examples, derived from public facts about mode, UID, inventory and two DT_NEEDED entries. The offsets are illustrative. Full publisher transcripts, QNX binaries, SDK and BSP caches are excluded. |
| `examples/elf-lab` | Four small x86_64 Linux ELF controls compiled from the included C sources using TinyCC 0.9.27 with -shared -nostdlib. GNU readelf 2.40 independently checked the dynamic metadata in [the capture](evidence/finalist/gnu-readelf.txt). These files exercise DT_NEEDED and SONAME on the host. |
| `examples/baseline.*`, `examples/candidate.*` and `evidence/qnx-rpi5/*.build` | Handwritten controls and fault-injection examples. Actual upstream changes are identified separately in the Pi 4 replay. |

Codex implemented the checker, prepared the lab materials and ran host-side verification in response to the entrant's project brief. The CLI runs locally without an AI service. QNX product and board names identify the target and provenance.
