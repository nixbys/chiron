# spidergraph-guide

A guided walk through the [Spidergraph](https://nixbys.github.io/spidergraph/) privacy and security playbook. It asks the Playbook's threat-model questions, suggests a tier and three domains with the same rules as the site's Stack Builder intake, then goes through one domain at a time with a link to each Playbook section.

## In Chiron

- The skill reads the Playbook through Chiron's own `web_fetch` tool, so it follows the published site and needs no copy of its content. Run it without `web_fetch` and Chiron will not offer it.
- Requests reach `nixbys.github.io` only. The threat-model answers stay in the chat and are never sent to the site.
- It never asks for identifying details: only categories (what you protect, who might target you, what failure would cost).

## Updating

The tier and domain rules mirror `public/shared/intake.js` in the spidergraph repository. When that file changes, update Step 2 to match and bump `version`.
