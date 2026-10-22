# AGENTS.md — ghidra-attestation-regime

Ghidra plugin that classifies firmware functions into attestation regimes (Computability Filter instantiated as ICS/embedded triage). Not a backdoor detector. Not a person-hour estimator.

## Commands

Set `JAVA_HOME` (JDK 21+) and `GHIDRA_INSTALL_DIR` (Ghidra 12.x) in the session.

```powershell
gradle test
gradle buildExtension
.\scripts\Install-AttestationRegimePlugin.ps1 -GhidraInstallDir $env:GHIDRA_INSTALL_DIR -PluginZip dist\AttestationRegimeClassifier-0.9.0.zip
```

`gradle test` is pure Java (no Ghidra runtime). `buildExtension` writes `dist/AttestationRegimeClassifier-0.9.0.zip`.

## Work rules

- Regime 3 analysis comes before Regime 2. Adversarial input dominates.
- Without a memory map, results default to a heuristic Cortex-M map and low confidence.
- Regime 3b (backdoor) is a flag, not automated. Do not claim PRF-embeddability is distinguishable from CRC tables.

## Pointers

- `README.md` — regimes, install, headless
- `CLAUDE.md` — pipeline, test classes, limitations
- `STATUS.md` — v0.9.0 feature checklist
- `data/stm32f407_memory_map.json` — example map
