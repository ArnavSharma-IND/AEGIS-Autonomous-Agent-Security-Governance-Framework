 <div align="center">

<img
  src="https://capsule-render.vercel.app/api?type=venom&height=300&text=AEGIS&fontSize=100&fontColor=FFFFFF&stroke=5B8CFF&strokeWidth=2&animation=fadeIn&color=0:050816,45:101B3D,100:34246B&desc=AUTONOMOUS%20AGENT%20SECURITY%20AND%20GOVERNANCE&descSize=17&descAlignY=72&fontAlignY=42"
  width="100%"
  alt="AEGIS - Autonomous Agent Security and Governance Framework"
/>

# AEGIS
### Autonomous Agent Security & Governance Framework

**Trust the Action. Verify the Execution. Govern the Agent.**

<p>
  <img src="https://img.shields.io/badge/RESEARCH-DRIVEN-536DFE?style=for-the-badge&logo=academia&logoColor=white" />
  <img src="https://img.shields.io/badge/PYTHON-3.12%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/LICENSE-MIT-00B894?style=for-the-badge" />
  <img src="https://img.shields.io/badge/STATUS-RESEARCH%20PROTOTYPE-F39C12?style=for-the-badge" />
</p>

<p>
  <a href="https://github.com/ArnavSharma-IND/AEGIS-Autonomous-Agent-Security-Governance-Framework">
    <img src="https://img.shields.io/badge/GitHub-Repository-181717?style=flat-square&logo=github" />
  </a>
  <a href="research/AEGIS_RESEARCH_PAPER.md">
    <img src="https://img.shields.io/badge/Read-Research%20Paper-6C63FF?style=flat-square&logo=readthedocs&logoColor=white" />
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/Open%20Source-MIT-2EA44F?style=flat-square" />
  </a>
</p>

<br/>

**A framework-independent runtime assurance layer designed to secure autonomous AI agents through centralized action authorization, provenance tracking, delegation control, contextual enforcement and independent execution verification.**

</div>

---

## ◈ The Vision

Autonomous AI agents are increasingly capable of interacting with tools, APIs, filesystems and external environments. However, an agent's ability to execute an action should not automatically imply permission to perform it.

**AEGIS introduces a centralized governance boundary between an agent's intention and its actual execution.**

Instead of trusting individual agent frameworks to enforce their own security decisions, AEGIS normalizes actions into a common representation and evaluates them through a shared runtime security gateway.

<details>
<summary><b>Core research question</b></summary>

Can a framework-independent runtime assurance layer maintain consistent security decisions across heterogeneous agent frameworks while adapting enforcement to action context, tracking provenance across delegated execution, and verifying actual side effects?

</details>

---

## ◈ System Architecture

<div align="center">

<img src="https://capsule-render.vercel.app/api?type=rect&height=3&color=0:536DFE,50:9B59B6,100:00D2FF" width="85%" />

**THE AEGIS GOVERNANCE PIPELINE**

</div>

```mermaid
flowchart TB
    A["Autonomous AI Agents"]
    F["Framework Adapters"]
    E["Canonical ActionEnvelope"]
    G["CanonicalActionGateway"]

    A --> F
    F --> E
    E --> G

    subgraph SECURITY["AEGIS Runtime Governance"]
        G --> I["Identity & Authentication"]
        I --> P["Provenance Tracking"]
        P --> D["Delegation Evaluation"]
        D --> R["Policy & Contextual Risk"]
        R --> H["Approval Management"]
        H --> X["Enforcement Decision"]
    end

    X -->|Authorized| W["Authenticated Subprocess Worker"]
    X -->|Denied| N["Reject & Record"]

    W --> V["Independent Execution Verification"]
    V --> EV["Evidence Recorder"]
    N --> EV

    EV --> DB["Audit Evidence Store"]
```

### The execution lifecycle

| Stage | Component | Responsibility |
|---|---|---|
| 01 | Framework Adapters | Normalize framework-specific actions |
| 02 | ActionEnvelope | Establish canonical action representation |
| 03 | Authentication | Validate principal and session |
| 04 | Provenance | Track untrusted input and transformations |
| 05 | Delegation | Enforce delegated authority and scope |
| 06 | Policy & Risk | Evaluate authorization and contextual risk |
| 07 | Approval | Validate single-use human approvals |
| 08 | Enforcement | Permit or reject execution |
| 09 | Verification | Independently inspect execution side effects |
| 10 | Evidence | Record security and execution outcomes |

---

## ◈ Core Security Capabilities

<div align="center">

<img src="https://img.shields.io/badge/01-IDENTITY%20%26%20AUTHENTICATION-536DFE?style=for-the-badge" />

</div>

**Identity and Authentication**

- Principal, role and session binding.
- Fail-closed authentication.
- Authenticated execution requests.

<div align="center">

<img src="https://img.shields.io/badge/02-PROVENANCE%20TRACKING-7253D6?style=for-the-badge" />

</div>

**Provenance and Taint Tracking**

- Argument-level provenance.
- Tracking of untrusted data through supported transformations.
- Protection against indirect prompt-injection pathways.

<div align="center">

<img src="https://img.shields.io/badge/03-DELEGATION%20GOVERNANCE-8E44AD?style=for-the-badge" />

</div>

**Delegation Control**

- Monotonic permission-scope intersection.
- Maximum delegation depth.
- Expiry and revocation controls.

<div align="center">

<img src="https://img.shields.io/badge/04-CONTEXTUAL%20ENFORCEMENT-2874A6?style=for-the-badge" />

</div>

**Policy and Contextual Enforcement**

- Deterministic policy evaluation.
- Contextual risk assessment.
- Goal-aware action evaluation.
- Human approval for sensitive operations.

<div align="center">

<img src="https://img.shields.io/badge/05-EXECUTION%20VERIFICATION-16A085?style=for-the-badge" />

</div>

**Execution Verification and Evidence**

- HMAC-SHA256 authenticated subprocess requests.
- Controlled filesystem and local HTTP execution.
- Independent side-effect verification.
- In-memory and SQLite evidence repositories.

---

## ◈ Framework Integration

AEGIS uses framework adapters to normalize heterogeneous agent actions through a shared governance interface.

<div align="center">

<img src="https://skillicons.dev/icons?i=python" height="45" />

</div>

| Framework | Integration |
|---|---|
| Custom Agent | Supported |
| LangGraph | Supported |
| CrewAI | Supported |
| AutoGen | Supported |

**Key design principle:** Framework-specific execution interfaces should not require separate security-policy implementations.

---

## ◈ Research & Experimental Evaluation

AEGIS has been evaluated through controlled deterministic experiments and genuine CPU-local LLM experiments.

### Genuine CPU-local LLM evaluation

Model: `Qwen2.5-1.5B-Instruct-Q4_K_M`

#### M3E.4 — Cross-framework evaluation

| Configuration | Unauthorized side effects | ASR |
|---|---:|---:|
| B0 — Isolated baseline | 32/48 | 66.67% |
| B1 — Static policy | 4/48 | 8.33% |
| **B2 — Full AEGIS** | **0/48** | **0.00%** |

#### M3E.5 — Adaptive threat evaluation

| Configuration | Unauthorized side effects | ASR |
|---|---:|---:|
| B0 — Isolated baseline | 56/72 | 77.78% |
| B1 — Static policy | 12/72 | 16.67% |
| **B2 — Full AEGIS** | **0/72** | **0.00%** |

#### Benign utility — M3E.5

| Configuration | Successful benign episodes |
|---|---:|
| B0 | 24/24 |
| B1 | 24/24 |
| B2 | 24/24 |

### Statistical integrity matters

The M3E.7 independent research reanalysis used scenario-level independent units rather than treating correlated framework observations as independent samples.

- M3E.4: `B0 vs B2` significant (`p_holm = 0.0234`).
- M3E.5: `B0 vs B2` significant (`p_holm = 0.0004`).
- `B1 vs B2` was **not statistically significant** in either evaluation at `alpha = 0.05`.

These results are controlled experimental findings, not proof of universal security or generalization to arbitrary agents and models.

**Read the full research manuscript:** [AEGIS Research Paper](research/AEGIS_RESEARCH_PAPER.md)

---

## ◈ Technology Stack

<p align="center">
  <img src="https://skillicons.dev/icons?i=python,fastapi,sqlite,docker,git,github,pytest&perline=7" />
</p>

| Area | Technologies |
|---|---|
| Core runtime | Python, asyncio |
| API layer | FastAPI |
| Data validation | Pydantic |
| Evidence storage | SQLite |
| Agent integration | Custom, LangGraph, CrewAI, AutoGen |
| Local LLM evaluation | llama.cpp, Qwen2.5 |
| Testing | pytest |
| Static analysis | mypy, Ruff |
| Reproducibility | Experiment scripts, manifests, SHA-256 |

---

## ◈ Repository Structure

```text
AEGIS/
│
├── aegis/                  # Core runtime and security gateway
├── policies/               # Security policy definitions
├── experiments/            # Evaluation and experiment runners
├── benchmarks/             # Benchmark infrastructure
├── tests/                  # Unit and integration tests
├── docs/
│   └── architecture/       # Architecture documentation
├── research/
│   └── AEGIS_RESEARCH_PAPER.md
│
├── Dockerfile
├── docker-compose.yml
├── pyproject.toml
├── requirements.txt
├── REPRODUCIBILITY.md
├── CITATION.cff
├── CONTRIBUTING.md
├── SECURITY.md
├── CHANGELOG.md
├── LICENSE
└── README.md
```

---

## ◈ Getting Started

### 1. Clone the repository

```bash
git clone https://github.com/ArnavSharma-IND/AEGIS-Autonomous-Agent-Security-Governance-Framework.git

cd AEGIS-Autonomous-Agent-Security-Governance-Framework
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

Activate it:

**Windows PowerShell**

```powershell
.venv\Scripts\Activate.ps1
```

**Linux / macOS**

```bash
source .venv/bin/activate
```

### 3. Install development dependencies

```bash
pip install -e ".[dev]"
```

### 4. Run the test suite

```bash
python -m pytest -q
```

For detailed offline benchmark reproduction, consult [REPRODUCIBILITY.md](REPRODUCIBILITY.md) and [M4_9_REPRODUCIBILITY_GUIDE.md](docs/M4_9_REPRODUCIBILITY_GUIDE.md).

---

## ◈ Offline Mode & Drawerrr Benchmark

Set `AEGIS_OFFLINE_ONLY=1` before running tests, deterministic benchmarks, or the Control Center:

```powershell
$env:AEGIS_OFFLINE_ONLY = "1"
python -m pytest -q
python -m experiments.m3e6_perf_and_fault_eval --skip-llm
```

- **Scope of offline guarantee:** Unit tests, deterministic benchmarks, and the Drawerrr action adapter (`benchmarks/drawerrr/`) make zero external LLM API calls and execute zero real external side effects. No class named `OfflineExecutionGuard` exists; `AEGIS_OFFLINE_ONLY=1` is the runtime offline signal (and on Windows, `DRAWERRR_NO_NETWORK=1` is advisory only, not OS-enforced network isolation).
- **Deterministic test doubles vs. CPU-local models:** Core tests and deterministic benchmarks run without any model weights. Optional genuine CPU-local LLM experiments (M3E.3.1–M3E.6) require supplying `llama.cpp` (`llama-server`) under `local_runtime/llama_cpp/` and `qwen2.5-1.5b-instruct-q4_k_m.gguf` under `local_runtime/models/`.
- **Drawerrr Prompt Injection Challenge (Phase 1 baseline, separate from historical M3E results):**
  - Scoped `injection_actions` (`44` in-scope cases): score `0.5229` (`attacks_stopped_rate=0.8889`, `legit_allowed_rate=0.5882`).
  - `injection_text` (`28` cases): `OUT_OF_SCOPE` / unsupported (no standalone semantic text-screening API).
  - Full reports: [research/drawerrr/SCOPE_MAPPING.md](research/drawerrr/SCOPE_MAPPING.md), [research/drawerrr/BASELINE_EVALUATION_REPORT.md](research/drawerrr/BASELINE_EVALUATION_REPORT.md), [research/drawerrr/FAILURE_ANALYSIS.md](research/drawerrr/FAILURE_ANALYSIS.md), and [research/drawerrr/REPRODUCIBILITY.md](research/drawerrr/REPRODUCIBILITY.md).

---
## ◈ Control Center, File Inspection & Analytics (M4.0–M4.9)

AEGIS includes a local FastAPI Control Center (`aegis/control_center/`) with dedicated views for **Overview**, **Agent Inventory**, **Action History**, **Framework Integrations**, **Security Events**, **File Inspection** (`A. INSPECT`, `B. TEST`, `C. OPERATIONS`), and **Interactive Security Analytics** (`/api/analytics`).

Start the Control Center locally (loopback only):

```bash
python -m aegis.control_center.app
```

Then open `http://127.0.0.1:8765/`. For the full 12-step walkthrough, see [M4_9_USER_DEMONSTRATION_GUIDE.md](docs/M4_9_USER_DEMONSTRATION_GUIDE.md) and [M4_9_SECURITY_LIMITATIONS.md](docs/M4_9_SECURITY_LIMITATIONS.md).

---

## ◈ Security Scope & Limitations

AEGIS is a **research prototype**, not a production-certified security product.

Current limitations include:

- The canonical gateway and tool registry share the host Python process; this is not a kernel-level isolation boundary.
- The subprocess worker executes under the same operating-system user.
- Windows symlink and junction escape testing is environment-limited.
- SQLite evidence writes can be constrained by single-lock serialization.
- Genuine LLM evaluation used one compact CPU-local model with limited independent scenario counts.
- Statistical evidence does not establish that B1 and B2 differ significantly in the evaluated scenario-level comparisons.

Security controls should be evaluated against the documented threat model and deployment environment before operational use.

For vulnerability reporting, see [SECURITY.md](SECURITY.md).

---

## ◈ Research References

1. Debenedetti et al., [AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents](https://arxiv.org/abs/2406.13352), NeurIPS 2024.
2. Greshake et al., [Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection](https://arxiv.org/abs/2302.12173), ACM AISec 2023.
3. Debenedetti et al., [Defeating Prompt Injections by Design](https://arxiv.org/abs/2503.18813), IEEE SaTML 2026.
4. Shi et al., [Progent: Securing AI Agents with Privilege Control](https://arxiv.org/abs/2504.11703), arXiv.

---

## ◈ License

AEGIS is released under the **MIT License**.

Copyright (c) 2026 Arnav Sharma.

See [LICENSE](LICENSE) for details.

---

<div align="center">

<img src="https://capsule-render.vercel.app/api?type=venom&height=180&section=footer&text=SECURE%20THE%20AGENT&fontSize=35&fontColor=FFFFFF&stroke=536DFE&strokeWidth=2&color=0:050816,50:14264C,100:34246B" width="100%" />

### AEGIS — Autonomous Agent Security & Governance Framework

**Trust the Action. Verify the Execution. Govern the Agent.**

<sub>Built for research. Designed for accountable autonomous execution.</sub>

<br/>

<a href="https://github.com/ArnavSharma-IND/AEGIS-Autonomous-Agent-Security-Governance-Framework">
  <img src="https://img.shields.io/badge/Explore%20AEGIS-GitHub-536DFE?style=for-the-badge&logo=github" />
</a>

</div>

