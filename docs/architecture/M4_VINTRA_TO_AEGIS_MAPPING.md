# M4 — Vintra to AEGIS Control Center Mapping Specification

This document maps every Vintra-specific visual, structural, and interactive element from the authoritative Vintra design specification to its exact **AEGIS Control Center** equivalent, preserving the 1440×900 `--u` scaling system, frosted-glass hierarchy, animations, and responsive rules.

---

## 1. Identity & Color Tokens

| Vintra Element | Vintra Value | AEGIS Equivalent |
|---|---|---|
| Product / Title | `Vintra — Vineyard Operations` | `AEGIS — Control Center` (`Trust the Action. Verify the Execution. Govern the Agent.`) |
| Page background | `#1a0f06` | `#060b16` (Midnight navy) |
| `--card` | `rgba(31,20,10,.80)` | `rgba(10,18,36,.80)` (Deep navy glass, `blur(18px) saturate(1.15)`) |
| `--tile` | `rgba(255,232,200,.045)` | `rgba(160,200,255,.045)` |
| `--line` / `--line2` | `rgba(255,226,190,.10)` / `.16` | `rgba(148,197,255,.11)` / `.18` |
| `--text` / `--muted` | `#f6ead8` / `#a8937a` | `#eef4ff` / `#8da2c4` |
| `--accent` / `--accent-d` | `#f2b25c` / `#c8873a` (Amber) | `#3b82f6` / `#6366f1` (Electric blue / violet with `#22d3ee` cyan highlights) |
| `--ink` | `#2b1a06` | `#050b18` (Dark ink on bright electric-blue/cyan fills) |
| Font | `Inter` (100–900, tabular-nums) | `Inter` (100–900, tabular-nums, `system-ui, sans-serif` fallback) |

---

## 2. Background & Spatial Canvas

| Vintra Element | AEGIS Replacement |
|---|---|
| Aerial autumn vineyard plate (`2688×1520`) + MAGI-2 mist loop | Local high-resolution `2688×1520` 3D-style aerial cybersecurity network terrain (`assets/aegis_network_world.png`) with subtle Web Animations API (`element.animate`) atmospheric drift (no fabricated live network traffic) |
| Vignette `rgba(20,10,3,.38)` | `radial-gradient(120% 90% at 60% 45%, transparent 55%, rgba(4,9,22,.48) 100%)` |
| Block 07 Catmull-Rom field SVG & ripe glows | Highlighted central **AEGIS Gateway Zone** Catmull-Rom SVG outline (`#7dd3fc` / `#38bdf8`) + Risk/Provenance soft violet/cyan glow ellipses (`stdDeviation=40`) |

---

## 3. Top Bar, Navigation Rail & Layer Chips

| Vintra Element | AEGIS Replacement |
|---|---|
| Grape mark + `Vintra` | Shield/Gateway mark (`linear-gradient(160deg,#60a5fa,#6366f1)`) + `AEGIS` (`31u/500`, `-.02em`) |
| Search `"Search blocks, varietals, crews..."` | `"Search agents, actions, policies, evidence..."` (filters live/displayed records) |
| Bell + `"LM" / "Lena M." / "Vineyard manager"` | Bell (badge shown only if real pending approvals/alerts > 0) + `"AG"` / `"AEGIS Admin"` / `"Governance Console"` |
| Rail (`63u -> 196u`): Overview, Blocks, Harvest, Crews, Messages, Orders | `Overview`, `Agents`, `Actions`, `Frameworks`, `Events`, `Analytics` (same `51u` rows, sliding `.act` & `.hi` pills, `.3s var(--ease)`) |
| Layer chips: `Brix`, `Canopy` | `Risk`, `Provenance` (toggles `.on` + activates `layer-risk` / `layer-provenance` SVG zone & node highlights) |

---

## 4. Map Markers & Detail Card

| Vintra Element | AEGIS Replacement |
|---|---|
| `Block 03 · Ripening` (`46.4%, 26.4%`) | `Node 01 · Configured` (`LangGraph` — `46.4%, 26.4%`) |
| `Block 05 · Ripening` (`78.3%, 26.7%`) | `Node 02 · Configured` (`CrewAI` — `78.3%, 26.7%`) |
| `Block 07 · Ready` (`63.3%, 48.1%`, ping ring) | `Node 03 · Selected` (`Custom Agent` — `63.3%, 48.1%`, electric-blue/cyan ping ring) |
| Block 07 detail card (`#det`, `262u` wide, grape photo, `Start picking`) | **Selected Agent Details** (`#det`, `262u` wide, local network node visual `assets/aegis_node_visual.png`, agent/framework/principal/risk/provenance/verification metadata, primary button **`Inspect Agent`** opening safe read-only inspection view — never bypassing `CanonicalActionGateway`) |

---

## 5. Floating Glass Cards

| Vintra Card | AEGIS Card & Data Source |
|---|---|
| **Harvest Overview** (`470×352u`, 2×2 tiles: Tonnes picked, Pickers out, Picked today, Grade A fruit) | **Security Overview** (`470×352u`, 2×2 tiles): **Actions Processed**, **Allowed Actions**, **Denied Actions**, **Prevention Rate** (from `GET /api/overview`; explicit empty/unavailable state when evidence store has 0 records, no fabricated live numbers) |
| **Work order WO-0837** (`470×150u`, 4 segments) | **Active Security Operation** (`470×150u`, 4 lifecycle stages: `REQUESTED`, `DECISION`, `EXECUTED`, `RESULT`; displays `"No active security operation"` when idle) |
| **Recent Messages** (`470×252u`, 3 rows) | **Recent Security Events** (`470×252u`, up to 3 rows from `GET /api/events`; shows decision badges & timestamps, or clean empty state) |
| **Varietals** (`340×278u`, 270° 3-ring donut + legend) | **Framework Distribution** (`340×278u`, 270° concentric arcs for `Custom`, `LangGraph`, `CrewAI`, `AutoGen` from `GET /api/frameworks`; explicitly distinguishes *Supported Adapter* vs *Observed Runtime Records*) |
| **Barrel Orders** (`550×278u`, 12-bar chart + floating tooltip) | **Security Analytics** (`550×278u`, 12-bar chart from `GET /api/research/summary` showing preserved `M3E.4` & `M3E.5` `B0`/`B1`/`B2` historical benchmark metrics, explicitly labeled *Historical Research (`M3E.4–M3E.5` CPU-Local)* — never mixed with `TEST_DOUBLE` or live telemetry) |
