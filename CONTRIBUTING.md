# Contributing to Core-IDS (`core-ids`)

Thanks for helping make Core-IDS safer and more reliable.

## Ground Rules

- **Security first.** Safety- and security-relevant changes require a test and
  a note in `docs/TARA.md` if they change a control.
- **No heap on the hot path.** `libs/ids_core_embedded/src` and firmware
  real-time loops must remain allocation-free. Use `FixedRingBuffer`,
  static storage, or caller-provided buffers.
- **Zero warnings.** The core builds with `-Wall -Wextra -Werror -Wpedantic
  -Wconversion -Wshadow -fno-exceptions -fno-rtti`.
- **Deterministic.** Avoid hidden I/O, locks, or unbounded loops in the
  20 ms control path.
- **Docs in English + Japanese.** Public-facing changes should update
  `README.md`; Japanese summaries go in `docs/ja/`.

## Workflow

1. Open an issue describing the problem and the intended fix.
2. Create a topic branch: `fix/<short-name>` or `feat/<short-name>`.
3. Add or update tests (`libs/.../tests`, `platform/.../tests`,
   `src/ids_core/test`).
4. Run the local suite:
   ```bash
   cmake -S libs/ids_core_embedded -B build/core -DCMAKE_BUILD_TYPE=Release
   cmake --build build/core -j && ctest --test-dir build/core --output-on-failure
   ```
5. Commit with a conventional message (`fix:`, `feat:`, `sec:`, `docs:`).
6. Open a pull request and fill in the security-impact checklist.

## Security-Impact Checklist (PR template)

- [ ] Does this change key handling, authentication, or authorization?
- [ ] Does this change the safety state machine or STO behavior?
- [ ] Does this add a new network/serial parser? If so, was it fuzzed?
- [ ] Are new failure paths fail-closed and audited?
- [ ] Are default credentials or dev keys introduced? (Must be no.)

## Reporting Security Issues

See `SECURITY.md`. Do not file public issues for vulnerabilities.
