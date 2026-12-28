# ADR 0005 — Apache-2.0 licence

Status: **proposed, to be confirmed by the maintainer before merge**

## Context

The plan presents Sealrun as open source and aims for interoperability: a public protocol allowing alternative servers and agents. The repository currently contains no licence file; without a licence, the code is legally "all rights reserved" by default, which contradicts the stated intention and blocks any third-party contribution or reuse.

## Proposed decision

Publish Sealrun under the **Apache-2.0 licence**, with the corresponding `LICENSE` file at the repository root.

## Rationale

- A permissive licence favouring adoption and interoperability, consistent with the goal of a public protocol and alternative implementations.
- An explicit patent grant clause, important for an infrastructure project likely to be integrated by third parties.
- Widespread use in the Go ecosystem and infrastructure agents: no learning friction for contributors and companies.

## Consequences

- Third parties may integrate Sealrun, including into proprietary products, without any obligation to give back their modifications.
- The choice is hardly reversible once third-party contributions are accepted under this licence; it must therefore be explicitly confirmed by the maintainer before merging the pull request that introduces it.

## Rejected alternatives

- **MIT**: shorter, but without a patent clause. Set aside in favour of Apache-2.0 for an infrastructure project.
- **AGPL-3.0**: protects against proprietary appropriation, but hinders enterprise adoption and the sought interoperability. Set aside, unless the maintainer prioritises reciprocity over adoption.
- **No licence for now**: leaves the project legally closed despite the open-source intention. Rejected.
