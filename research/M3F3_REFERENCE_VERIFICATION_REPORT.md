# AEGIS M3F.3 — Reference Verification Report

**Date:** 2026-12-21  
**Target Manuscript:** `research/AEGIS_RESEARCH_PAPER.md`  
**Browser Verification Attempt:** `chrome_devtools` (`browser` subagent) attempted to inspect the four primary arXiv abstract pages (`2406.13352`, `2503.18813`, `2302.12173`, `2504.11703`).  
**Access Limitation:** Failed to connect to Chrome (`DevToolsActivePort` not found at default Chrome profile). Under M3F.3 rules (*"Do not treat search snippets as sufficient verification... If the source cannot be accessed, retain the placeholder"*), **all four `[REFERENCE VERIFICATION REQUIRED]` placeholders are retained intact in `research/AEGIS_RESEARCH_PAPER.md`**.

---

## Reference Verification Table

| # | Candidate Reference | Manuscript Claim (`AEGIS_RESEARCH_PAPER.md`) | Verification Status | Preprint vs Peer-Reviewed Note |
|---|---|---|---|---|
| **1** | **AgentDojo:** *AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents* — E. Debenedetti, J. Zhang, M. Balunović, L. Beurer-Kellner, M. Fischer, F. Tramèr (`arXiv:2406.13352`) | Section 2 & References #1: *"AgentDojo (`v1.2`, package `0.1.35`, verified in `pyproject.toml`)"* | **UNVERIFIED EXTERNALLY (Browser Unavailable)**; local `agentdojo==0.1.35` package verified in `pyproject.toml` & `experiments/agentdojo/` | Must confirm NeurIPS 2024 Datasets & Benchmarks publication details vs `arXiv:2406.13352` preprint on primary page. |
| **2** | **CaMeL:** *Defeating Prompt Injections by Design* — E. Debenedetti, I. Shumailov, T. Fan, J. Hayes, N. Carlini, D. Fabian, C. Kern, C. Shi, A. Terzis, F. Tramèr (`arXiv:2503.18813`) | Section 2: *"capability-based/information-flow tool authorization `[REFERENCE VERIFICATION REQUIRED]`"* | **UNVERIFIED (Browser Unavailable)** | Must confirm `arXiv:2503.18813` abstract/sections and whether peer-reviewed venue (e.g., IEEE SaTML) is listed on the primary record. |
| **3** | **Greshake et al.:** *Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection* — K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz, M. Fritz (`arXiv:2302.12173`, ACM AISec 2023, DOI `10.1145/3605764.3623985`) | Section 2: *"prompt-injection defenses `[REFERENCE VERIFICATION REQUIRED]`"* | **UNVERIFIED (Browser Unavailable)** | Must verify primary arXiv/ACM AISec 2023 record and confirm whether the claim should be split into threat model (`Greshake et al.`) vs defense baselines. |
| **4** | **Progent:** *Progent: Programmable Privilege Control for LLM Agents* — T. Shi, J. He, Z. Wang, H. Li, L. Wu, W. Guo, D. Song (`arXiv:2504.11703`) | Section 2: *"runtime policy enforcement `[REFERENCE VERIFICATION REQUIRED]`"* | **UNVERIFIED (Browser Unavailable)** | Must confirm `arXiv:2504.11703` preprint status (vs peer-reviewed status) and exact privilege-control mechanism from primary record. |

---

## Required Action to Resolve
Enable Chrome remote debugging (`chrome://inspect/#remote-debugging`) or inspect the four primary pages directly (`arxiv.org/abs/2406.13352`, `2503.18813`, `2302.12173`, `2504.11703`) before replacing placeholders in `research/AEGIS_RESEARCH_PAPER.md`.
