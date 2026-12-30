# CampX Phase 1 — Structural Inspection & Graph Reconstruction

## Purpose and strict scope

This workflow performs **DEX-native structural mapping only**. It does not reconstruct Java source, interpret timetable/business logic, inspect network/API behavior, design notifications, or modify/rebuild the APK.

The original DEX archive remains the source of truth. The workflow starts with the APK's primary DEX (`base/classes.dex`, the standard `classes.dex` entry), then can be expanded to all seven DEX files without changing the analysis method.

## Analysis stages

1. **Inventory and hierarchy** — package tree, class/method/field inventories, class provenance, duplicate class definitions, inheritance/interface relationships, and class hierarchy graph.
2. **Structural relationships** — method call sites and call graph, class dependencies, class instantiations, class-constant references, package dependencies, and method-to-field read/write relationships.
3. **Control-flow reconstruction** — one DOT CFG for each method with code/basic blocks, with a searchable index and a bounded SVG preview set for the most complex methods.

All stages use one in-memory Androguard `Analysis` instance per selected DEX scope. Cross-references are built once after all selected DEX files have been loaded.

## Tools

- **Androguard 4.1.4** — primary DEX parser and structural analysis engine.
- **NetworkX** — graph construction and GraphML/GEXF export.
- **Graphviz** — DOT authoring and bounded SVG rendering.
- **Gephi** — optional desktop exploration of GraphML/GEXF exports.

## Persistent storage and checkpoints

The workflow creates or reuses the GitHub Release tag `phase1-structural-inspection`.

Immediately after each stage finishes, it uploads a separate `.tar.zst` checkpoint and a SHA-256 sidecar to that release:

- `phase1-<scope>-<run-id>-stage01-inventory.tar.zst`
- `phase1-<scope>-<run-id>-stage02-relationships.tar.zst`
- `phase1-<scope>-<run-id>-stage03-control-flow.tar.zst`

It also uploads a source snapshot before analysis begins, a combined complete archive after all stages finish, and a run-record archive from the workflow's always-run finalizer. Thus a later-stage failure or cancellation does not erase an earlier completed stage. These are GitHub Release assets, not short-retention Actions artifacts. The repository is public, so checkpoint assets are public too.

Every checkpoint is named with the workflow run ID, allowing multiple analyses to coexist rather than overwrite earlier runs. The release assets include SHA-256 files for integrity checks.

## Output formats

- CSV and JSON: searchable inventories and indexes.
- TXT: readable package tree.
- GraphML and GEXF: editable class, package, call, and field-access graphs for Gephi or other graph tools.
- DOT: source graph descriptions, including per-method CFGs.
- SVG: selected diagram previews rendered by Graphviz.
- TAR.ZST: durable stage checkpoints and combined report archive.

## Run modes

- `dex_scope=primary`: analyse only `base/classes.dex` first. This is the recommended initial validation run.
- `dex_scope=all`: analyse all seven preserved DEX files and resolve cross-DEX references together.

`render_limit` controls only how many of the most complex method CFGs receive SVG previews. DOT CFGs are preserved for all methods with basic blocks.

## Important interpretation limits

These graphs represent statically recoverable structure from DEX. Reflection, runtime-generated code, dynamic dispatch, native code, and runtime-dependent behavior can create relationships that static analysis cannot fully resolve. A missing graph edge is not proof that a runtime relationship does not exist.

The workflow intentionally avoids semantic conclusions. It records structural connections only.
