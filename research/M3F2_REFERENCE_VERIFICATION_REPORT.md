# AEGIS M3F.2 — Reference Verification Report

**Date:** 2026-12-21  
**Target Document:** `research/AEGIS_RESEARCH_PAPER.md`  
**Verification Method Attempted:** `search_web` candidate discovery + `browser` subagent (`chrome_devtools`) direct page inspection  
**Limitation Encountered:** `chrome_devtools` could not connect to Chrome (`DevToolsActivePort` not found at `C:\Users\Arnav Sharma\AppData\Local\Google\Chrome\User Data\DevToolsActivePort`). Per M3F.2 rules (*"Do not cite a paper based only on a search-result snippet... If browsing is unavailable, document the limitation instead of inventing verification... If a source cannot be verified, leave the placeholder intact"*), **all four `[REFERENCE VERIFICATION REQUIRED]` placeholders remain intact in `research/AEGIS_RESEARCH_PAPER.md`**.

---

## Summary of Placeholder Status

| # | Location (`AEGIS_RESEARCH_PAPER.md`) | Claim / Context | Candidate Source Identified (`search_web` only) | Verification Status |
|---|---|---|---|---|
| 1 | Section 2 & References #1 (`AgentDojo v1.2`, `0.1.35`) | Benchmark suite version & upstream attribution | *AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents* — E. Debenedetti, J. Zhang, M. Balunović, L. Beurer-Kellner, M. Fischer, F. Tramèr (`arXiv:2406.13352`, DOI `10.48550/arXiv.2406.13352`, NeurIPS 2024 Datasets & Benchmarks) | **UNVERIFIED (Snippet Only — Browser Unavailable)**; local `agentdojo==0.1.35` package verified in `pyproject.toml` |
| 2 | Section 2 (`capability-based/information-flow tool authorization`) | Control/data-flow separation & capability/provenance authorization | *Defeating Prompt Injections by Design* (CaMeL) — E. Debenedetti, I. Shumailov, T. Fan, J. Hayes, N. Carlini, D. Fabian, C. Kern, C. Shi, A. Terzis, F. Tramèr (`arXiv:2503.18813`) | **UNVERIFIED (Snippet Only — Browser Unavailable)** |
| 3 | Section 2 (`prompt-injection defenses`) | Indirect prompt injection threat model & defenses | *Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection* — K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz, M. Fritz (`arXiv:2302.12173`, ACM AISec 2023, DOI `10.1145/3605764.3623985`) | **UNVERIFIED (Snippet Only — Browser Unavailable)** |
| 4 | Section 2 (`runtime policy enforcement`) | Runtime programmable privilege / policy control for LLM agents | *Progent: Programmable Privilege Control for LLM Agents* — T. Shi, J. He, Z. Wang, H. Li, L. Wu, W. Guo, D. Song (`arXiv:2504.11703`) | **UNVERIFIED (Snippet Only — Browser Unavailable)** |

---

## Detailed Verification Notes

1. **AgentDojo (`arXiv:2406.13352`)**
   - **Claim in Manuscript:** *"Prior work spans agent security benchmarks such as AgentDojo (`v1.2`, package `0.1.35`, verified in `pyproject.toml`)..."*
   - **Source Type:** Primary benchmark paper (NeurIPS Datasets and Benchmarks Track) + open-source repository (`ethz-spylab/agentdojo`).
   - **Why Left Unverified:** `agentdojo==0.1.35` is verified locally in `pyproject.toml` and `experiments/agentdojo/`, but the external paper's exact author list, NeurIPS volume/pages, and DOI were only observed in `search_web` summaries because `chrome_devtools` could not open the landing page.

2. **CaMeL (`arXiv:2503.18813`)**
   - **Claim in Manuscript:** *"capability-based/information-flow tool authorization `[REFERENCE VERIFICATION REQUIRED]`"*
   - **Source Type:** Primary research paper on capability-based and information-flow defense against prompt injections.
   - **Why Left Unverified:** Identified via `search_web` only; direct inspection of `https://arxiv.org/abs/2503.18813` and its IEEE SaTML publication record was blocked by browser unavailability.

3. **Greshake et al. (`arXiv:2302.12173` / ACM AISec 2023)**
   - **Claim in Manuscript:** *"prompt-injection defenses `[REFERENCE VERIFICATION REQUIRED]`"*
   - **Source Type:** Primary foundational paper defining Indirect Prompt Injection (IPI) in LLM-integrated applications.
   - **Why Left Unverified:** Identified via `search_web` only; direct inspection of the arXiv/ACM DL page was blocked by browser unavailability.

4. **Progent (`arXiv:2504.11703`)**
   - **Claim in Manuscript:** *"runtime policy enforcement `[REFERENCE VERIFICATION REQUIRED]`"*
   - **Source Type:** Primary research paper on programmable runtime privilege/policy enforcement for LLM agents.
   - **Why Left Unverified:** Identified via `search_web` only; direct inspection of `https://arxiv.org/abs/2504.11703` was blocked by browser unavailability.

---

## Next Step to Complete Verification

Enable Chrome remote debugging (`chrome://inspect/#remote-debugging`) or manually inspect the four URLs above (`arxiv.org/abs/2406.13352`, `arxiv.org/abs/2503.18813`, `arxiv.org/abs/2302.12173`, `arxiv.org/abs/2504.11703`) to confirm exact bibliographic metadata before replacing the placeholders in `research/AEGIS_RESEARCH_PAPER.md`.
