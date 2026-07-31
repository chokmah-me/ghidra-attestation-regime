# Build Status

## Current Build Status (v0.9.0)

- ✅ Pure-Java model & decision tree: 108 tests passing (MemoryRegionTest 10 tests fixed, FIELDBUS SourceType)
- ✅ JSON memory map parser: reads STM32F407 fixture and S7 I/O memory map
- ✅ Call-graph propagation with improved regime-based classification
- ✅ ControlFlowAnalyzer: CBRANCH predicate tracing, hasFunctionPointerUsage detection
- ✅ Plugin classes, UI menu integration, report generator: all compiled and included in ZIP
- ✅ MarkerService wiring: colored margin markers in Listing view per regime
- ✅ InputSourceTagger: call-chain taint propagation (CALL opcode inter-procedural tracing)
- ✅ InputSourceTagger: computed address range analysis (Varnode def-use chain constant folding, depth 4)
- ✅ FunctionGraph coloring: vertex background colors per regime (via FunctionGraphPlugin)
- ✅ Headless analysis script: Step 5 propagation + memory map argument support
- ✅ PropertyMapManager persistence: RegimeClassification implements Saveable; classifications survive Ghidra restart
- ✅ FIELDBUS SourceType: industrial field bus support (Profibus, EtherNet/IP, Modbus) for PLC analysis
- ✅ Ghidra 12.x extension loading: extension.properties, Module.manifest, jackson deps in lib/
- ✅ Tools > Attestation Regime menu in CodeBrowser (requires File > Configure to enable)
- ✅ Install script: scripts/Install-AttestationRegimePlugin.ps1
- ✅ Confirmed end-to-end on zephyr-hello_world_stm32f4.elf: 170 functions (17 R1, 143 R3a, 10 Provenance)
- ✅ Memory map persistence: last-used path saved to tool Options, auto-reloads on programOpened
- ✅ SVD peripheral size computed from register offsets (was hardcoded 4KB)
- ✅ MemoryRegion null-safe constructor: 108 tests passing

## PLC and Industrial Control System Support

The classifier can analyze firmware from PLCs (Siemens S7, Beckhoff, Allen-Bradley) and other embedded systems beyond ARM Cortex-M:

**Architecture flexibility:**
- **Target:** Any architecture Ghidra supports (ARM Cortex-M, x86, x86-64, MIPS, RISC-V, custom S7 bytecode via processor module)
- **Limitation:** Only ARM Cortex-M has a built-in heuristic memory map. Other architectures require a custom memory map JSON file
- **Critical:** A Ghidra processor module must first load and disassemble/decompile the binary. The classifier operates on Ghidra's P-code (architecture-neutral IR), not raw assembly

**Example: Siemens S7-300/400 PLC**

Use case (Stuxnet-relevant): analyzing PLC firmware that controls critical processes (centrifuge drives, SCADA, power grids).

Steps:
1. Install Ghidra s7-ghidra processor module (community, not official)
2. Load S7 firmware .bin or .s7p file in Ghidra
3. Run auto-analysis with s7-ghidra processor active
4. Provide memory map: `data/siemens_s7_io_memory_map.json` (or your own annotated variant)
5. Run Classify All Functions — Profibus reads/writes will be flagged as FIELDBUS → Regime 3a
6. Taint propagates: any function reading from Profibus-fed data becomes Regime 3a

**New SourceType: FIELDBUS**

- Maps: `MemoryRegion.PeripheralClass.FIELDBUS` → `InputSource.SourceType.FIELDBUS` → `AttestationRegime.REGIME_3A`
- Covers: Profibus DP/PA, EtherNet/IP, Modbus TCP/RTU, CANopen, other industrial buses
- Rationale: ICS buses are network-like (Regime 3a: adversarial input dominance) but distinct from point-to-point comms (UART, Ethernet)
- Regime: 3a (white-box analysis only)

**Memory map format (same as ARM):** see `data/siemens_s7_io_memory_map.json` for a documented example. The JSON format is architecture-agnostic; addresses are canonical within the binary's address space.
