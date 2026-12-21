# Time Machine — Coding Standards

## 1. Scope

These standards apply to all new and modified project code, including C/C++, eBPF programs, Rust, tests, benchmarks, workloads, scripts, and build configuration. They apply equally to complete files, snippets, patches, and source archives.

Documentation is a mandatory part of implementation, not a separate optional task. Code with missing, inaccurate, or outdated required documentation is incomplete.

## 2. Documentation language and style

- Write all code comments in English.
- Use Doxygen for C/C++ public and internal interfaces and Rustdoc for Rust interfaces.
- Use ordinary engineering comments within implementations and language-appropriate comments in scripts and build configuration.
- Explain why the implementation is designed as it is, not merely what each instruction does.
- Avoid redundant comments that restate obvious code. Document every relevant contract without requiring a comment on every line.

## 3. Documentation requirements

| Subject | Required documentation |
| --- | --- |
| Files | Purpose, responsibilities, and architectural role. |
| Classes and structures | Responsibilities, invariants, ownership, and lifetime. |
| Functions and methods | Purpose, parameters, return values, preconditions, postconditions, and failure semantics, where applicable. |
| Fields | Non-obvious semantics, units, valid ranges, and constraints. |
| Algorithms | Operating principles, rationale, and relevant trade-offs. |
| Memory management | Ownership, borrowed references, allocation strategy, and resource lifetime. |
| Concurrency | Thread ownership, permitted concurrent operations, synchronization, publication, and memory ordering. |
| Optimizations | Rationale, assumptions, trade-offs, and measurement status. |
| Error handling | Error conventions, event loss, recovery, and controlled degradation. |
| eBPF | Execution context, verifier constraints, CO-RE assumptions, map and helper semantics. |
| Tests | Scenario, invariant under test, and rationale for non-obvious setup. |

Document interface contracts in declarations. Use implementation comments to explain non-obvious decisions and operation ordering rather than duplicating interface documentation.

## 4. Documentation maintenance

- Preserve existing relevant documentation when modifying or refactoring code.
- Update comments in the same change as the implementation they describe.
- Do not silently shorten or discard documentation when providing full files, patches, or archives.
- Remove or correct obsolete comments rather than preserving misleading claims.
- Distinguish guaranteed properties from assumptions, intended behavior, and unverified performance expectations.

The earlier exclusion of existing `workloads/` files applied only to a one-time documentation pass. New and modified workload code follows these standards.

## 5. Engineering principles

The primary invariant is that Time Machine must not substantially worsen the problem it is diagnosing.

- Keep memory consumption bounded and event loss observable.
- Avoid dynamic allocation, unnecessary copies, blocking I/O, and unnecessary synchronization on the event hot path.
- Prefer data-oriented layouts and explicit ownership and lifetime contracts.
- Move work to batch or chunk boundaries and cold paths where appropriate.
- Minimize kernel-side work and use the least privileges required.
- Avoid unjustified abstractions and speculative optimizations. Measure performance changes before claiming improvements.
- Validate correctness and performance using tests, benchmarks, and real project workloads.

Documentation must not introduce runtime overhead, unnecessary abstractions, or additional runtime checks solely for documentation purposes.

## 6. Review checklist

Before considering a change complete, verify that:

- [ ] New and modified code follows the documentation requirements.
- [ ] Comments are in English and match the actual implementation.
- [ ] Ownership, lifetime, invariants, and concurrency contracts are explicit where relevant.
- [ ] Non-obvious decisions and performance trade-offs are explained.
- [ ] Error handling and limitations are documented.
- [ ] Existing relevant documentation has been preserved and updated.
- [ ] Validation results and unverified assumptions are clearly distinguished.
