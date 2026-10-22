# AGENTS.md — ghidra-attestation-regime

## What this is
Ghidra plugin that classifies embedded firmware functions into three attestation regimes: formally provable, statistically testable, or adversarial-input exposure.

Full agent guidance for this repo lives in `CLAUDE.md`; this file is the cross-tool summary. Read `CLAUDE.md` before substantive work.

## Layout (top level)
- `CITATION.cff`
- `CLAUDE.md`
- `LICENSE`
- `README.md`
- `RELEASE_NOTES.md`
- `STATUS.md`
- `build.gradle`
- `data`
- `ghidra-headless-analyze.ps1`
- `ghidra_scripts`

## Work rules
- Work from the README first; it is the canonical description of purpose, layout, and any build or verify commands.
- Do not change verdicts, locked data tables, or published artifacts without the user's explicit word.
- Keep changes small and receipt-backed: name the commit or artifact a claim rests on.

## Canonical docs
- `README.md` — purpose, usage, and status.
- `CITATION.cff` — how to cite the associated paper/record.
- `LICENSE` — terms of use.
