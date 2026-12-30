# AEGIS M3F.5 — Primary Source Reference Verification

**Date:** 2026-12-21  
**Method Attempted:** Ordinary browser navigation via `chrome_devtools` (`browser` subagent) to primary arXiv abstract pages (`2406.13352`, `2503.18813`, `2302.12173`, `2504.11703`).  
**Outcome:** **BLOCKED (Browser Unavailable)** — `DevToolsActivePort` not found at `C:\Users\Arnav Sharma\AppData\Local\Google\Chrome\User Data\DevToolsActivePort`. Per M3F.5 rules (*"Do not use search-result snippets as primary verification... Preserve unresolved placeholders and document the failure"*), **all `4` placeholders remain unresolved**.

| # | Candidate Reference | Primary URL | Outcome | Preprint vs Peer-Reviewed Note |
|---|---|---|---|---|
| **1** | **AgentDojo** (`arXiv:2406.13352`) | `https://arxiv.org/abs/2406.13352` | **UNVERIFIED EXTERNALLY** (local `agentdojo==0.1.35` package verified in `pyproject.toml`) | Must verify NeurIPS 2024 Datasets & Benchmarks venue vs `arXiv:2406.13352` preprint on primary page. |
| **2** | **CaMeL** (`arXiv:2503.18813`) | `https://arxiv.org/abs/2503.18813` | **UNVERIFIED (Browser Unavailable)** | Must verify exact authors, abstract, and peer-reviewed status on primary page. |
| **3** | **Greshake et al.** (`arXiv:2302.12173`, ACM AISec 2023, DOI `10.1145/3605764.3623985`) | `https://arxiv.org/abs/2302.12173` | **UNVERIFIED (Browser Unavailable)** | Must verify primary arXiv/ACM AISec 2023 record and claim alignment (indirect prompt injection threat vs defenses). |
| **4** | **Progent** (`arXiv:2504.11703`) | `https://arxiv.org/abs/2504.11703` | **UNVERIFIED (Browser Unavailable)** | Must verify preprint vs peer-reviewed status and privilege-control claims on primary page. |
