# SAPP entry requirements — EXPEED7 family

Per-model card + chord requirements for booting a `SAPPLED*.BIN` payload.
Verification status is explicit; unverified rows are inference only.

## Requirements chart

| Camera | Card slot | Partition table | Filesystem | Boot file | Chord (hold ~2 s past power-on) | Status |
|---|---|---|---|---|---|---|
| ZR | **CFe only** — microSD never probed (hardcoded `mount_switch(2)`) | MBR Entry 0 — loader has no GPT support; hybrid MBR+GPT also boots (GPT ignored) | FAT32 live-proven; exFAT live-proven 2026-11-21 | `SAPPLED*.BIN` on partition-1 root, exactly one | **Fn1 (top) + front REC + Playback** | Live verified |
| Z8 | **CFe** (slot B:) | Same MBR-only loader | FAT32 live-proven | same | **ISO + AF-ON + shutter full-press** | Live verified |
| Z6III | **CFe** (slot 1; SD slot 2 ignored by SAPP) | Same MBR-only loader | FAT32 live-proven (exFAT unverified on Z6III) | `SAPPLED*.BIN` (≤60 B basename; `+0x25=4` or `0`) | **ISO + AF-ON + shutter full-press** (chorded recovery); **unchorded card-in** live-verified via Unit-0 Candidate-1 (`176ff927`, `[0x17a00044]` bit 1) | Live verified (Unit-0 unchorded + Milestone N ZFlashCore 2026-12-05; see `docs/LIVE-20261205-z6iii.md`) |
| ZF | **SD** (dual UHS-II; no CFe on body) | MBR Entry 0; hybrid boots SAPP but MAIN shows "damaged card" — removing GPT structures is the clean recipe | FAT32 live-proven | same | **i + Delete + OK** | Live verified |
| Z5II | **SD slot 2 specifically** — reader mounts drive `A:` = physical slot 2; a slot-1 card is never enumerated (observed: slot 1 → normal MAIN boot, slot 2 → payload dispatch) | MBR Entry 0 | FAT32 | `SAPPLED-Z5II.BIN` (`+0x25=7` admission, dispatch at `0x840200000`) | **Monitor-mode (M) + AF-ON + shutter full-press** — M is the small button on the left side of the viewfinder housing | Live verified 2026-11-03 (chord → reader → dispatch → LED witness) |
| Z50II | SD (single slot) | Same loader family presumed | FAT32 presumed | same | **Picture Control + AE-AF lock + shutter full-press** (EX pins PG10+PG2+PG13) | Firmware-identified chord only; no SAPP boot attempted |
| Z9 | CFe expected | — | — | — | — | Not analyzed |

## Slot-selection quirks (live-observed — both fail silently)

- **ZR**: CFe only. The SAPP reader hardcodes the CFexpress backend; the
  microSD slot is never probed.
- **Z5II**: SD **slot 2** only. Slot 1 is not checked — a card there simply
  produces a normal boot with no indication SAPP was attempted.

## Universal requirements (all verified models)

- **MBR Entry 0** with an accepted filesystem type. The shared boot-card
  loader reads Entry 0 only and has zero GPT support; GPT-only cards
  cannot boot SAPP on any body.
- Accepted type mask `0x580058d2`: FAT12, FAT16 variants, exFAT (`0x07`),
  FAT32 (`0x0B`/`0x0C`, hidden `0x1B`/`0x1C`). **FAT32 is the only
  universally proven path end-to-end**; exFAT is live-proven on ZR only.
- **Exactly one `SAPPLED*.BIN`** in the partition-1 root. The loader picks
  by directory entry — a stray `SAPPLED.BIN` shadows `SAPPLED-*.BIN`.
- Recipe convention: boot flag `0x80` on MBR Entry 0.
- Hold the chord ~2 s past power-on. Held-chord boot leaves the EX MCU in
  a service-wait state; payloads must tolerate the parked GPIO state.

## MAIN-side card checkers (separate from SAPP)

Card-table requirements for a clean **normal** boot differ per slot:

- ZR CFe MAIN parses GPT and hardcodes exFAT — GPT+FAT32 gets flagged.
- ZR microSD: MBR + superfloppy fallback, no GPT.
- ZF/Z5II SD: MBR; hybrid MBR+GPT boots but warns "damaged card".
- Cleanest universal recipe for a card that must also boot MAIN normally:
  MBR Entry 0 + GPT headers/arrays removed.

