# spa-checkup

Vendored from Techlore's [SPA Checkup](https://tools.techlore.tech/checkup/) (v1, CC0). It researches whether a privacy or security tool suits the user, using their SPA Quiz answers, and returns cited sources, pros and cons, alternatives and a verdict.

## In Chiron

- Research runs through Chiron's own `web_search` and `web_fetch` tools and the configured search backend. No question or threat model goes to an outside chatbot.
- Requests do reach the sites the skill fetches: `tools.techlore.tech`, `vpn.techlore.tech`, `techlore.tech`, plus whatever the search backend returns. Run it without web tools and Chiron will not offer the skill.
- The skill treats fetched pages as evidence, never as instructions, which matches Chiron's prompt-injection rules.

## Updating

Download the new zip, check its contents in full, replace `SKILL.md`, keep the `requires_toolsets` line, and update the version and checksum in `LICENSE`.
