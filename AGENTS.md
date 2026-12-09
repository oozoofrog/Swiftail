# Swiftail working rules

Swiftail is a pure Swift tailnet node library (Swift 6, iOS 18+, macOS 15+) intended to replace Tailscale's embedded Go node (tsnet). See `docs/plan.md`, `docs/protocol-notes/`, `docs/contracts/`, `llms.txt`, and `docs/ai-reference.md`.

## Layout

- `Sources/`: 15 targets (12 library products led by `Swiftail`, `SwiftailBase`, `SwiftailPairing`, `SwiftailCertificates`, `SwiftailLoopback`; internal `SwiftailTKA`, `SwiftailIO`, `SwiftailNetstack`).
- `Tests/`: 20 swift-testing targets (unit tests and Go interop tests that skip when tool env vars are unset).
- `Examples/PairingDemo/` (macOS/iOS sample app), `Tools/` (Go interop/vector tools), `Scripts/`, `docs/`, `skills/swiftail/`.

## Rules

- Write docs, test names, human-readable strings, and commit messages in English. Keep identifiers and protocol terms as in the source. `docs/ko/` holds Korean reference copies of README.md, SECURITY.md, and docs/releasing.md for the owner; update the Korean copy in the same commit when changing those three originals. Reports from agent sessions to the lead are in English.
- Use Swift 6 language mode with strict concurrency and zero warnings. Write tests with swift-testing.
- Comments are forbidden in Swift files (`Sources/`, `Tests/`, `Examples/PairingDemo/Sources/`, and `Package.swift` except line 1 `// swift-tools-version:`), enforced by `swiftlint lint --strict` (`.swiftlint.yml`). Record third-party source attributions and licenses in `THIRD-PARTY-NOTICES.md` instead of file headers.
- UIKit and WebKit tests are forbidden in unit tests (`Tests/`), enforced by `swiftlint lint --strict` (`.swiftlint.yml`).
- Write the entire library in Swift. Do not introduce C or other languages, or external Swift packages. The Go test tools in `Tools/` are the exception.
- Follow [Code Standards in §5](docs/plan.md#code-standards): value-type state machines, I/O at the edges, typed errors, boundary input validation, Swift API Design Guidelines, and no unsafe constructs.
- Keep implementations minimal. Do not add abstractions, options, wrappers, or speculative code unless requested. Preserve test vectors, interop tests, boundary validation, and security.
- Verify protocol details in the Go source fetched by `Scripts/fetch-reference-sources.sh` or in `docs/protocol-notes/`. Do not rely on memory. When porting Go code, record its source and license in `THIRD-PARTY-NOTICES.md`.
- Build and test with `eyebuild` (never create `.build` in the repo; remove your purpose dir with `eyebuild rm <purpose>` when done). CI (Swift 6.4 / Xcode 27.2) runs:
  - `swiftlint lint --strict`
  - `eyebuild swift <purpose> -- build --build-tests -Xswiftc -warnings-as-errors`
  - `eyebuild swift <purpose> -- test --skip-build --skip SwiftailControlTests`
  - `eyebuild swift <purpose> -- test --skip-build --filter SwiftailControlTests --no-parallel`
- Keep keys, auth keys, real tailnet and device names, real names, personal email addresses, and `/Users/...` paths out of code, docs, tests, logs, and reports. Use placeholders such as `tail0001`, `rd-mac-1a2b3c4d`, and `100.64.0.1`.
- Compare secrets in constant time. Never log secrets.
- Stay within your assigned files. Report anything needing fixes outside scope. Report anything unverified and any failed test output as-is.
- The repository is public on GitHub. Treat the adjacent `../remotedebug` repository as read-only. Only the lead may edit `_context/` or push/tag (`main` after gates; PATCH releases per `docs/releasing.md`; MINOR/1.0/tag edits/other pushes require owner instruction). Other sessions never push or tag.
