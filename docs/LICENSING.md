# Licensing and attribution

Argus is released under the MIT License (`LICENSE`). The integrated upstream
projects keep their own licenses. Argus does not relicense them and does not
copy their source code into this repository.

## Upstream projects

| Specialist | Upstream | License | What Argus uses |
|------------|----------|---------|-----------------|
| ATHENA | [elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) | MIT (code), CC-BY-4.0 (skill content, `LICENSE-CONTENT`) | Reads `SKILL.md` frontmatter from the operator's own install |
| HERMES | [smicallef/spiderfoot](https://github.com/smicallef/spiderfoot) | MIT | Invokes the `sf.py` CLI installed by the operator |
| ECHO | [sherlock-project/sherlock](https://github.com/sherlock-project/sherlock) | MIT | Invokes the `sherlock` CLI installed by the operator |
| VIGIL | [projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei) | MIT | Invokes the `nuclei` CLI and reads its JSONL output |
| VANGUARD | [usestrix/strix](https://github.com/usestrix/strix) | Apache-2.0 | Invokes the `strix` CLI inside its own Docker sandbox and reads its reports |

License texts and copyright remain with the upstream projects. If you
redistribute a bundle that includes any upstream tool, include that project's
license and notices as required by its terms.

## Attribution rules used by Argus

- Every finding records `source_specialist` and `source_tool`.
- Raw artifacts record their upstream URL in the artifact metadata.
- The assessment report names the methodology source and repeats its
  attribution line.
- ATHENA skill content is never copied into Argus; only metadata (name,
  description, path) is read at runtime. CC-BY-4.0 attribution is preserved even
  though Argus does not redistribute the content.
- AI-assisted VANGUARD findings are marked `ai_assisted` and
  `requires_manual_validation`; Argus does not present Strix output as its own
  analysis.

## Trademarks

Project names are used descriptively to identify the upstream tools. No
endorsement by the upstream maintainers is implied.

## Third-party services

ECHO contacts public sites, HERMES may query public data sources, VIGIL fetches
targets directly, and VANGUARD sends target context to the configured LLM
provider. Review each provider's terms and your authorization before running
them. Argus does not enable third-party API modules or OAST/interactsh by
default.
