# AEGIS M3F.7 — Citation Verification Report

**Date:** 2026-12-21  
**Target Manuscript:** `research/AEGIS_RESEARCH_PAPER.md`

---

| # | Paper | Status | Preprint vs Peer-Reviewed Metadata | Claim Support & Revision |
|---|---|---|---|---|
| **1** | **AgentDojo** | **VERIFIED — PRIMARY SOURCE AND CLAIM SUPPORT** | **Peer-reviewed:** *NeurIPS 2024 Datasets & Benchmarks Track* (`Advances in Neural Information Processing Systems 37`, pp. `82895–82920`, DOI `10.52202/079017-2636`). **Preprint:** `arXiv:2406.13352` (19 June 2024). Local `agentdojo==0.1.35` verified in `pyproject.toml`. | Supports benchmark framing (`97` tasks, `629` security test cases). Manuscript does not claim AEGIS reproduces the full AgentDojo benchmark. |
| **2** | **Greshake et al.** | **VERIFIED — PRIMARY SOURCE AND CLAIM SUPPORT** | **Peer-reviewed:** *Proceedings of the 16th ACM Workshop on Artificial Intelligence and Security (AISec '23)*, Nov. 2023, pp. `79–90`, DOI `10.1145/3605764.3623985`. **Preprint:** `arXiv:2302.12173` (23 Feb. 2023). | Foundational *indirect prompt injection threat* paper (not a defense system). Manuscript Section 2 revised from `"prompt-injection defenses"` to `"indirect prompt injection threat analysis"` to match the source accurately. |
| **3** | **CaMeL** | **VERIFIED — PRIMARY SOURCE AND CLAIM SUPPORT** | **Peer-reviewed:** *2026 IEEE Conference on Secure and Trustworthy Machine Learning (SaTML)*, DOI `10.1109/SaTML68715.2026.00040`. **Preprint:** `arXiv:2503.18813` (24 Mar. 2025). | Cites the 2026 IEEE SaTML publication as primary with the 2025 `arXiv:2503.18813` preprint noted. Supports control/data-flow separation and capability-based tool authorization. |
| **4** | **Progent** | **VERIFIED — PRIMARY SOURCE AND CLAIM SUPPORT** | **Preprint only:** `arXiv:2504.11703` (v3, initial submission 16 Apr. 2025, latest revision 14 May 2026, DOI `10.48550/arXiv.2504.11703`). | Corrected title from earlier `"Progent: Programmable Privilege Control for LLM Agents"` to current v3 title **"Progent: Securing AI Agents with Privilege Control"**. Supports deterministic tool-level privilege policies and dynamic monotonic updates; manuscript explicitly notes AEGIS does not implement Progent's DSL. |
