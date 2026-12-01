# AgentSec overview assets

## Facts and scope

The English README overview describes public source commit
`f7496a9e057cf0722f486b859a733fa04e61e15e` (database 2.34.0). It uses the
ivory, graphite and orange paper-card direction of the DPR overview. DPR's
runner, receipts and approval mechanism are not AgentSec capabilities.

| Visible fact | Public implementation or documentation |
| --- | --- |
| Reviewed sources become selected, regression-tested rules | [Project overview](../project-overview.md#intelligence-is-broader-than-detector-coverage), [contribution requirements](../../CONTRIBUTING.md#threat-source-requirements) |
| The scan loads bundled intelligence locally; catalogue size is not executable coverage | [README](../../README.md#when-to-use-agentsec), [CLI](../../src/agentsec/cli.py), [database loader](../../src/agentsec/threat_db.py) |
| The operator selects one explicit root and scope | [Examples](../examples.md#scan-scopes-and-repository-traversal), [runner](../../src/agentsec/engine/runner.py) |
| Lockfiles, package metadata, hashes and agent configuration supply evidence | [Current coverage](../../README.md#what-it-checks-today), [analyzers](../../src/agentsec/analyzers/) |
| The bounded scan discovers inputs, then runs applicable detectors | [Runner](../../src/agentsec/engine/runner.py), [discovery](../../src/agentsec/engine/discovery.py) |
| Three named detector families are registered | [Registry](../../src/agentsec/detectors/registry.py) |
| Target content is not executed or modified; scans do not request the network | [Safety contract](../../AGENTS.md#security-invariants), [scope and safety](../../README.md#scope-and-safety), [safe input reads](../../src/agentsec/analyzers/safe_io.py) |
| Human, JSON v2 and SARIF reports separate findings, diagnostics, exclusions and coverage | [Report contracts](../project-overview.md#report-contracts), [output implementations](../../src/agentsec/output/) |
| Exit codes are 0 for complete applicable checks without findings, 1 for findings, 2 for incomplete/error; 2 takes precedence and findings remain | [ScanResult](../../src/agentsec/models.py), [verdict guide](../examples.md#verdicts-and-exit-codes) |
| The inert fixture resolves keyv 6.0.0 as critical / confirmed; that establishes presence, not execution | [Fixture](../../tests/fixtures/shai_hulud/positive/package-lock.json), [regression test](../../tests/integration/test_shai_hulud_detector.py), [concrete examples](../../README.md#concrete-examples) |
| Response playbooks guide manual evidence collection, containment, remediation and verification | [Playbooks](../response-playbooks/), [response data](../../data/response-playbooks.json) |
| Git history, archive contents and host state remain outside coverage; no result certifies a clean system | [Coverage limits](../../README.md#what-it-checks-today), [scope and safety](../../README.md#scope-and-safety) |

No future detector, catalogue count, performance measurement or automatic
response is illustrated. Hook presence alone does not establish compromise.
The overview covers the single-root workflow; batch mode and the metadata
feed remain documented in the README.

## Previous image and variants

The previous [workflow PNG](agentsec-workflow.png) remains available. Its dark
blue/cyan five-stage diagram shows inputs, scanning, detection, reporting and
response. It lacks explicit exit-code decisions and groups JSON/SARIF under
response rather than reporting. The new primary image separates these roles
and states the coverage boundary.

The reviewed public tree contains one English raster workflow, no translated
overview and no editable SVG source for it. No language variant is regenerated.
The technical Mermaid source in [the project overview](../project-overview.md#data-and-execution-flow)
is retained.

## Generation

The [self-contained English prompt](prompts/agentsec-overview.en.txt) contains
only public project facts and a closed visible-text and connector inventory.
Generation uses the existing `gemini-image` CLI with model
`gemini-3-pro-image`, one image per call and aspect `3:2`. The automatic ceiling
is two calls for this visual.

The official [standard API pricing](https://aistudio.google.com/docs/pricing#gemini-3-pro-image),
checked on 2026-12-01, lists USD 0.134 per 1K/2K output image and USD 0.24 per
4K output image. Input, text/thinking and taxes are additional. Estimates are
not verified provider billing. The CLI does not expose a usage or invoice record.

## Accepted output and review

Generated and visually reviewed on 2026-12-01:

- [Primary English overview](agentsec-overview.png): PNG, 1264 × 848 pixels.
- [Native response](originals/agentsec-overview.native.jpg): JPEG, 1264 × 848
  pixels, preserved byte for byte.
- Exactly one CLI/API generation call returned one image. No errors, rejected
  attempts or second call. Estimated image-output cost: USD 0.134 for this
  visual. Provider billing and any other projects' usage were not inspected.

The native JPEG was converted locally to PNG without resizing or cropping.
Converter-added EXIF was removed from the PNG without changing its compressed
pixel data. The native JPEG retains the provider's C2PA provenance metadata.
No additional native resolution is claimed. Typography is rasterized and
display requires no external fonts or service. The standalone prompt may
produce a different layout or wording if used again.

The accepted PNG was opened at native size and at 1000 pixels wide. All
visible strings, detector IDs, versions, exit-code rows and limits were read.
The four arrows were traced: intelligence to scan, selected root to scan,
discovery to applicable detectors, and scan to report. The repository input
enters the scan at its right edge rather than the top edge requested by the
brief, without crossing the output arrow. This placement keeps the intended
data flow. There are no return arrows or automatic response paths.

The public-code CLI was run against the inert positive, negative and
unsupported-lockfile fixtures. The positive run returned exit 1, complete,
with `keyv@6.0.0` as `critical / confirmed`. The negative run returned exit 1,
complete, without a critical finding or diagnostic. The unsupported run
returned exit 2, incomplete, identified binary `bun.lockb`, and retained its
collected finding. An empty explicit root returned exit 0, complete, without
findings. These are bounded fixture checks, not a general security assessment.

The scope is documentary. No runtime, intelligence data, schema, builder,
release authorization or existing technical diagram was changed. The complete
runtime/package release gate was not rerun for this image update.

### SHA-256 provenance

| File | SHA-256 |
| --- | --- |
| `prompts/agentsec-overview.en.txt` | `06dc39b56701e073b410c8151f98b2602e53ccf7e0c15f739a4d64854367fb8a` |
| `originals/agentsec-overview.native.jpg` | `739d26dea80bfe5d59acb574dd47601bb6c4f48e9e5751af919993f84c0ae3d4` |
| `agentsec-overview.png` | `1fa9d0d14ca0f7cc2e20ccb63b627cfecf44117a63bb1f98cbc25ff4a30e71a0` |
