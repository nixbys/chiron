# ADR 010: Run the Stack Inside a Dedicated VM

**Status:** Accepted
**Date:** 2026-12-23

## Context

[ADR 001](001-toolchain-sidecar-isolation.md) moves tool execution into a sidecar
container, so a compromised tool lands in a container with an allowlist and rate
limits rather than in the app. The whole stack still shares the host's kernel,
though, and the Quick Start presents a plain container install on a daily-use
machine as the normal setup. Two things about what Chiron does make that the
wrong default:

- **The agent reads untrusted content and drives active tools.** OSINT results,
  scraped pages, PDFs and malware samples can carry prompt injection, and the same
  agent can call recon, web-exploitation and cracking tools. ADR 001's allowlist
  and rate limits decide which binaries run, not what an injected instruction asks
  them to do. The threat model lists this as Known Gap 1.
- **A container is not a strong boundary against the host kernel.** One container
  escape, a mistaken volume mount or an added capability puts an attacker next to
  everything else on the operator's machine: password managers, keys, personal
  files. The toolchain sidecar already runs with `NET_RAW` and `NET_ADMIN`
  (`docker-compose.security.yml`) so nmap and masscan can scan.

## Decision

**The recommended deployment is the whole stack inside one dedicated virtual
machine.** A plain container install on the host stays supported for development
and passive-only use, and the docs label it that way.

- **Everything runs inside the VM, unchanged:** Odysseus, the toolchain sidecar,
  Ollama, SpiderFoot, OpenSearch and the rest, with the same compose files. Any
  hypervisor works.
- **Models stay inside the VM.** Ollama runs in the VM, on the CPU by default, with
  GPU passthrough optional. The VM does not call an LLM endpoint on the host: that
  would open a path from the most exposed machine to a host service, and the
  Ollama API has no authentication. Leave `OLLAMA_BASE_URL` pointing inside the VM,
  not at `host.docker.internal` on the host.
- **Network:** scanning traffic leaves through the VM's own network path, for
  example a VPN configured inside the VM, so it never mixes with the host's
  everyday traffic. No shared folders by default; reports leave through an explicit
  export.
- **Secrets:** API keys (`.env`) and `data/` live only inside the VM.
- **Snapshots:** take one before each engagement, and roll back after testing
  untrusted samples.

## Consequences

- **Stronger boundary.** A compromise has to escape both a container and the
  hypervisor to reach the operator's own files and accounts, and engagement
  traffic is separate from personal traffic.
- **Cost.** The VM needs its own RAM and disk on top of the stack's (the models
  alone take several GB), CPU-only inference is slower, and GPU passthrough
  depends on the hardware and hypervisor.
- **Docs.** The Quick Start recommends the VM and links here. Tested VM steps
  (resources, networking, the snapshot routine, exporting reports) go in
  `docs/vm-deployment.md` once a real VM build has been checked end to end; they
  are not written ahead of that test.
- **Out of scope:** shipping a ready-made VM image.
