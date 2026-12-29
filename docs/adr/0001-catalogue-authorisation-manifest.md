# ADR 0001 — The signed catalogue is an authorisation manifest

Status: accepted (phase 0, merged 2026-12-28; v0.1 completed 2026-12-29)

## Context

The initial plan described a signed command catalogue containing, for each command, "a definition specific to each OS". If that definition is a PowerShell or shell script, the catalogue becomes an arbitrary code deployment mechanism: whoever obtains the catalogue signing key — or has a booby-trapped catalogue signed — obtains code execution across the whole fleet, exactly what Sealrun's promise claims to prevent for the server. The risk is simply moved from the server to the catalogue key, with maximal impact.

## Decision

- Command implementations are **compiled into the agent binary**, reviewed as code, and versioned with it.
- The signed catalogue is an **authorisation manifest**: for each command, it declares the identifier, compatible platforms, risk level (read-only or sensitive), parameter schema and maximum execution duration.
- The catalogue **never** contains a script, a command line, or any execution definition, in any form.
- A command present in the catalogue but absent from the binary is refused; a command present in the binary but absent from the catalogue is refused. Both conditions are necessary.
- Adding a command therefore requires a new agent version; the catalogue can only activate, restrict or withdraw commands already shipped.

## Consequences

- Compromising the catalogue key does not grant arbitrary code execution: at worst, it authorises commands already present in the binary, always bounded by local policy and, for sensitive operations, by operator authorisation.
- The pace of adding commands is that of agent releases, slower than deploying scripts. This is an accepted cost: it is the price of the security promise.
- Security review of a command happens at agent code review, once, not at every catalogue signature.
- Executors (native, PowerShell) are internal implementation details of the binary; the server and the catalogue know nothing about them.

## Rejected alternatives

- **Signed scripts in the catalogue**: maximum flexibility, but the catalogue key becomes equivalent to root access across the fleet. Rejected.
- **Scripts signed by a distinct "code" key**: moves the problem without solving it, and duplicates the binary update chain, which already does this work with its own guarantees. Rejected.
- **Dynamically loaded plugins**: attack surface and trust complexity disproportionate for a minimalist agent. Rejected for initial versions; reconsiderable only with signature and isolation equivalent to the binary.
