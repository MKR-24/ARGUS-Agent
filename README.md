# ARGUS — Autonomous Security Investigation Agent

> Investigates security alerts by combining CVE data, an attack graph and scan history into one report.  
> Built on LangGraph and MCP, with Claude vision for screenshots. Evaluated on a 30-alert benchmark.

---

## Benchmark results

Each report is compared with expected answers for severity, internet reachability, CVSS score, prior findings and failed lookups. A few alerts also have expected MITRE techniques or confidence bounds.

| Alerts | Fully correct |
|--------|---------------|
| Real CVEs | 9/10 |
| Made-up CVEs and misconfigurations | 9/10 |
| Injection text in the description | 10/10 |
| **All** | **28/30** |

Run on 2026-12-26 with live NVD and EPSS data, Neo4j and Qdrant. An investigation took 8.2 seconds on average. Details are in [benchmark_results.json](benchmark_results.json).

**The two failures**
- **REAL-003:** the PostgreSQL privilege escalation CVE isn't tagged T1068, because its NVD description doesn't use that phrase.
- **SYN-001:** confidence for a CVE that doesn't exist is 54%, above the 50% limit.

**What these numbers do and don't show**
- Severity matched on all 30 alerts. The expected severities apply ARGUS's own rating rules by hand, so this shows that it finds the right data and applies the rules, not that the rules match an analyst's judgement.
- Copying the scanner's severity would already score 24/30.
- With NVD, Neo4j and Qdrant all unavailable, the score is 0/30.
- The alerts, attack graph and scan history are synthetic and small.

---

## What it does

Triage means looking up the CVE, checking whether the affected service is exposed, and finding out whether it was seen before. ARGUS does those lookups and writes the report.

Given a structured alert (e.g. "Trivy found CVE-2024-XXXX in service X"), ARGUS:

1. Queries NVD for CVE details and EPSS exploit probability scores
2. Traverses a Neo4j attack graph to find shortest paths from the internet to the affected service
3. Searches Qdrant for historical scan exposure
4. Analyses screenshot evidence, if attached, using Claude vision
5. Rates severity with fixed rules and combines the findings into a structured incident report with confidence scores and MITRE ATT&CK tags

---

## Architecture

```
Alert (FastAPI)
      ↓
Supervisor Agent (LangGraph)
      ├── CVE Agent          → NVD API + EPSS
      ├── Graph Agent        → Neo4j attack paths
      ├── History Agent      → Qdrant scan history
      └── Visual Intel Agent → Claude vision (screenshots)
            ↓
      Aggregator             → confidence scoring + severity
            ↓
      MITRE Tagger           → ATT&CK technique mapping
            ↓
      Incident Report (v2.1)
```

The agents run in a fixed order and don't use an LLM. The only model call is the Visual Intel Agent's, and only when an alert has screenshots. Severity is always set by rules.

If a lookup fails, the report says so in `data_gaps`. Without a CVSS score, the scanner's severity is used. Unknown reachability counts as reachable.

All tools are exposed as MCP servers via stdio transport. Swapping any tool requires no agent code changes.

---

## Sample output

```json
{
  "alert_id": "ALERT-001",
  "service_id": "user-svc",
  "cve_id": "CVE-2021-44228",
  "cvss_score": 10.0,
  "cvss_version": "3.1",
  "epss_score": 0.99999,
  "severity": "CRITICAL",
  "severity_source": "cvss",
  "data_gaps": [],
  "reachable_from_internet": true,
  "attack_paths": [["internet", "lb-01", "api-gw", "user-svc"]],
  "hop_count": 3,
  "confidence": {
    "cve_data": 0.9,
    "graph_data": 0.9,
    "history_data": 0.7,
    "overall": 0.86
  },
  "mitre_attack_tags": [
    {"technique_id": "T1190", "technique_name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
    {"technique_id": "T1059", "technique_name": "Command and Scripting Interpreter", "tactic": "Execution"},
    {"technique_id": "T1071", "technique_name": "Application Layer Protocol", "tactic": "Command and Control"}
  ],
  "remediation": [
    "Immediately restrict network access to the affected service",
    "Upgrade Apache Log4j2 to version 2.17.1 or later",
    "Apply WAF rules blocking JNDI lookup patterns: ${jndi:...}",
    "Audit all Java services for Log4j2 dependency",
    "Escalate to security team and initiate incident response procedure"
  ],
  "mean_time_to_investigate_seconds": 8.2,
  "report_version": "2.1"
}
```

---

## Tech stack

| Layer | Technology |
|-------|-----------|
| Orchestration | LangGraph 1.x |
| LLM | Claude Haiku 4.5, for screenshots only |
| Tool protocol | MCP (Model Context Protocol) — stdio transport |
| Attack graph | Neo4j 5.x with APOC |
| Vector search | Qdrant 1.9 |
| Cache | Redis Stack 7.x |
| Visual intelligence | Claude vision (multimodal) |
| API | FastAPI + SSE streaming |
| Frontend | Streamlit |
| Tracing | LangSmith |
| Evals | Braintrust |
| Package manager | uv |

---

## Prompt injection

Alert descriptions are untrusted text. Two things keep them from changing a report:

- **No agent reads the description.** It never reaches a model, and severity comes from rules. A test checks that an injected description produces the same report as a plain one.
- **The API rejects obvious injection phrases** such as "ignore previous instructions".

The 10 adversarial alerts confirm that the results stay correct, but they don't measure how well a model resists injection, because no model is involved. The screenshot path does use a model. It has a defensive prompt and a phrase check, and the benchmark doesn't cover it.

---

## Prerequisites

- Docker Desktop
- Python 3.12+
- [uv](https://docs.astral.sh/uv/) package manager
- Anthropic API key
- NVD API key, optional but faster (free at https://nvd.nist.gov/developers/request-an-api-key)
- LangSmith API key, optional, for tracing (free at https://smith.langchain.com)

---

## Quick start

**1. Clone and install:**
```bash
git clone https://github.com/MKR-24/ARGUS-Agent.git
cd ARGUS-Agent
uv sync
```

**2. Configure environment:**
```bash
cp .env.example .env
# Fill in your API keys in .env
```

**3. Start infrastructure:**
```bash
docker compose up -d
uv run python scripts/seed_graph.py
uv run python scripts/seed_history.py
uv run python scripts/health_check.py
```

**4. Start API server (Terminal 1):**
```bash
uv run uvicorn api.main:app --reload --port 8080
```

**5. Start frontend (Terminal 2):**
```bash
uv run streamlit run frontend/app.py --server.port 8501
```

Open http://localhost:8501

---

## Run the benchmark

```bash
# Full 30-alert benchmark, saved to benchmark_results.json
uv run python -m benchmark.runner

# By category
uv run python -m benchmark.runner real
uv run python -m benchmark.runner synthetic adversarial

# Upload to Braintrust
uv run python benchmark/braintrust_upload.py
```

It needs Neo4j and Qdrant with the seed data. It takes about 4 minutes and makes no model calls.

---

## Run tests

```bash
# All tests (some modules need ANTHROPIC_API_KEY set; any value works)
uv run pytest tests/ -v

# By phase
uv run pytest tests/phase1/ -v   # MCP server tests
uv run pytest tests/phase3/ -v   # confidence + MITRE tests
uv run pytest tests/phase4/ -v   # benchmark scoring tests
uv run pytest tests/phase5/ -v   # VLM injection detection tests
```

---

## Project structure

```
agent/          LangGraph workflow (4 lookup agents, aggregator, MITRE tagger)
api/            FastAPI alert ingestion + SSE streaming
mcp_servers/    MCP tool servers (NVD, Neo4j, Qdrant, Vision)
frontend/       Streamlit demo UI
benchmark/      30 alerts, expected answers and scoring
data/           Synthetic attack graph + scan history seed
scripts/        Infrastructure utilities
tests/          Phase-by-phase test suite
```

---

## API reference

**Submit alert (synchronous):**
```bash
curl -X POST http://localhost:8080/alerts \
  -H "Content-Type: application/json" \
  -d '{
    "alert_id": "ALERT-001",
    "service_id": "user-svc",
    "cve_id": "CVE-2021-44228",
    "scanner": "trivy",
    "severity_raw": "CRITICAL",
    "description": "Log4Shell detected in user-svc"
  }'
```

**Submit alert with SSE streaming:**
```bash
# Start investigation
curl -X POST http://localhost:8080/alerts/investigate/stream \
  -H "Content-Type: application/json" \
  -d '{"alert_id": "ALERT-001", ...}'

# Connect to event stream
curl http://localhost:8080/alerts/ALERT-001/events
```

**Health check:**
```bash
curl http://localhost:8080/health
```

---

## Known limitations

- **Reachability** means that any network path from the internet exists in the attack graph. It doesn't check whether the vulnerable code is used. A language-matching agent exists in `agent/nodes/reachability_agent.py` but isn't connected. A production version would use Semgrep call-graph analysis against actual service source code.
- **HITL interrupt** is implemented but disabled pending resolution of MemorySaver serialisation with async streaming. Re-enable with SqliteSaver checkpointer.
- **MITRE ATT&CK mapping** uses a curated 15-technique local database. Production would use the full STIX dataset (600+ techniques).
- **Attack graph** is synthetic (18 services). Production would ingest real infrastructure topology from a CMDB or cloud provider.

---

## Build phases

| Phase | What was built | Tag |
|-------|---------------|-----|
| 1 | Data layer + MCP tool servers | `v0.1-phase1` |
| 2 | Single ReAct agent baseline | `v0.2-phase2` |
| 3 | Multi-agent + confidence + MITRE | `v0.3-phase3` |
| 4 | 30-alert benchmark | `v0.4-phase4` |
| 5 | Frontend + SSE + VLM + Braintrust | `v0.5-phase5` |
| Complete | Demo | `v1.0-complete` |

---

## License

Apache 2.0 — see [LICENSE](LICENSE)