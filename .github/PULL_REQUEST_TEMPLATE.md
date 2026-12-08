## Summary

Describe the change and which layer(s) of **Kore-IDS** it affects (`libs/ids_core_embedded`, `firmware/rpi3_baremetal`, `firmware/esp32_ids`, `platform/linux_edge_ids`, `src/`).

## Security-Impact Checklist

- [ ] Does this change key handling, authentication, or authorization?
- [ ] Does this change the safety state machine or STO behavior?
- [ ] Does this add a new network/serial parser? If so, was it tested against malformed/fuzz inputs?
- [ ] Are new failure paths fail-closed and audited?
- [ ] Are zero hardcoded credentials or dev keys introduced? (Must be unchecked/no.)

## Verification

- [ ] `./scripts/verify_all.sh --suite core` (`ASan+UBSan`, GTest, `cppcheck`)
- [ ] `./scripts/verify_all.sh --suite rpi3` (`aarch64` baremetal + QEMU `raspi3b`)
- [ ] `./scripts/verify_all.sh --suite esp32` (ESP-IDF + `esp32sim`)
- [ ] `./scripts/verify_all.sh --suite edge` (`valgrind` + `cppcheck`)
- [ ] `./scripts/verify_all.sh --suite ros2` (`colcon test` + E2E)
- [ ] Updated `README.md`, `docs/TARA.md`, or `CHANGELOG.md` if applicable
