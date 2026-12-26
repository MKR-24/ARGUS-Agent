# ARGUS — Autonomous Security Investigation Agent

> Investigates security alerts by combining CVE data, an attack graph and scan history into one report.  
> Built on LangGraph and MCP, with Claude to explain the result. Evaluated on a 52-alert benchmark.

**[Open the live demo](https://argus-agent.streamlit.app/)**

[![The start page: what ARGUS does, and four sample alerts with the scanner's rating and the ARGUS rating on one scale](docs/start.png)](https://argus-agent.streamlit.app/)

![The alert queue: the selected alert shows its verdict, reason and next steps](docs/queue.png)

The web page includes 32 recorded investigations, so it also runs locally without Docker or API keys:

```bash
uv run streamlit run frontend/app.py
```

The switch above the queue shows the same alerts investigated with Neo4j stopped. ARGUS then closes nothing, because it can't check installed versions. Alerts you mark as done are kept only until you reload the page.

---

## Benchmark results

Each report is compared with expected answers for severity, installed version, internet exposure, known exploitation, CVSS score, scan history, duplicates and failed lookups.

| Alerts | Fully correct |
|--------|---------------|
| Real CVEs | 10/10 |
| Made-up CVEs and misconfigurations | 10/10 |
| Injection text in the description | 10/10 |
| Triage: patched, unreachable and duplicate findings | 22/22 |
| **All** | **52/52** |

| Severity rating | Correct | Too low | Too high |
|-----------------|---------|---------|----------|
| ARGUS | 52/52 | 0 | 0 |
| Copying the scanner | 29/52 | 5 | 18 |

Run on 2026-12-26 with live NVD and EPSS data, Neo4j and Qdrant. An investigation took 7.1 seconds on average. Details are in [benchmark_results.json](benchmark_results.json).

**What these numbers do and don't show**
- They show that ARGUS finds the right facts and applies its rules. They don't show that the rules match an analyst's judgement: the same rules were applied by hand to write the expected severities.
- ARGUS was developed against these alerts, so there is no held-out test set. Expect lower scores on alerts it hasn't seen.
- The alerts, attack graph, software inventory and scan history are synthetic and small. The CVE data is real.

---

## What it does

Triage means looking up the CVE, checking whether the affected service is exposed, and finding out whether it was seen before. ARGUS does those lookups and writes the report.

Given a structured alert (e.g. "Trivy found CVE-2024-XXXX in service X"), ARGUS:

1. Looks up the CVE in NVD, its EPSS exploit probability, and whether CISA lists it as exploited
2. Finds paths from the internet to the affected service in a Neo4j graph, with the service's owner and criticality
3. Compares the installed version with the versions NVD lists as affected
4. Checks the scan history for open duplicates, earlier fixes and accepted risks
5. Analyses screenshot evidence, if attached, using Claude vision
6. Rates severity with fixed rules and combines the findings into a structured incident report with confidence scores and MITRE ATT&CK tags

---

## Architecture

```
Alert (FastAPI)
      ↓
Supervisor Agent (LangGraph)
      ├── CVE Agent          → NVD (CVSS, affected versions, CISA list) + EPSS
      ├── Graph Agent        → Neo4j attack paths, owner, criticality
      ├── Version Agent      → installed vs. affected versions
      ├── History Agent      → Qdrant scan history
      └── Visual Intel Agent → Claude vision (screenshots)
            ↓
      Aggregator             → confidence scoring + severity
            ↓
      MITRE Tagger           → ATT&CK technique mapping
            ↓
      Analyst Note           → Claude explains the finished report (optional)
            ↓
      Incident Report (v2.4)
```

The agents run in a fixed order, and severity is always set by rules. Claude is used in two places: to read screenshots, if an alert has any, and to write a short note that explains the finished report. The note can't change the report. Without an Anthropic API key, everything except these two steps works.

If a lookup fails, the report says so in `data_gaps`. Without a CVSS score, the scanner's severity is used. Unknown reachability counts as directly reachable.

### Severity rules

The first rule that matches decides:

| Severity | When |
|----------|------|
| INFORMATIONAL | The installed version is outside every affected range |
| The scanner's rating | There is no CVSS score (at least HIGH if CISA lists the CVE) |
| CRITICAL | Exposed, and CVSS is 9.0 or higher, or 7.0 or higher and on CISA's list |
| HIGH | CVSS is 7.0 or higher, or on CISA's list, or exposed with EPSS above 30% |
| MEDIUM | CVSS is 4.0 or higher, or any path from the internet |
| LOW | Everything else |

"Exposed" means that only load balancers and gateways sit between the internet and the service. A service behind another service counts as exposed only if its criticality is high.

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
  "severity_reason": "CVSS is 9.0 or higher, and the service is directly reachable from the internet.",
  "affected": "affected",
  "component": "Log4j",
  "installed_version": "2.14.1",
  "fixed_version": "2.15.0",
  "known_exploited_since": "2021-12-10",
  "data_gaps": [],
  "reachable_from_internet": true,
  "attack_paths": [["internet", "lb-01", "api-gw", "user-svc"]],
  "hop_count": 3,
  "exposure": "direct",
  "owner": "identity",
  "criticality": "high",
  "prior_status": "open",
  "prior_record": {
    "id": "scan-024",
    "service": "user-svc",
    "cve": "CVE-2021-44228",
    "severity": "CRITICAL",
    "scanner": "trivy",
    "date": "2025-11-03",
    "status": "open",
    "note": "Upgrade blocked by a vendor library that needs Log4j 2.14"
  },
  "duplicate_of": "scan-024",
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
    "Add this alert to the open finding scan-024",
    "Escalate to the identity team now",
    "Check the service's logs for signs of exploitation. If you find any, start incident response",
    "Limit access to the service until it is fixed, if possible",
    "Upgrade Log4j 2.14.1 to 2.17.1 or later, which also fixes the follow-up CVEs",
    "If the upgrade has to wait, remove the JndiLookup class from log4j-core. WAF rules for ${jndi:...} help but can be bypassed"
  ],
  "mean_time_to_investigate_seconds": 6.7,
  "report_version": "2.4"
}
```

---

## Tech stack

| Layer | Technology |
|-------|-----------|
| Orchestration | LangGraph 1.x |
| LLM | Claude Opus 5.6 for the analyst's note (set `ANALYST_NOTE_MODEL` to change it), Claude Haiku 4.5 for screenshots |
| Tool protocol | MCP (Model Context Protocol) — stdio transport |
| Attack graph | Neo4j 5.x with APOC |
| Scan history | Qdrant 1.9, exact-match lookup |
| Cache | Redis Stack 7.x |
| Visual intelligence | Claude vision (multimodal) |
| API | FastAPI + SSE streaming |
| Frontend | Streamlit |
| Tracing | LangSmith |
| Evals | Braintrust |
| Package manager | uv |

---

## Prompt injection

Alert descriptions are untrusted text. Only the analyst's note sends them to a model, and these things keep them from changing a report:

- **The note comes last.** Severity and all other findings are final before the model is called, and the note is stored in its own field.
- **The description is passed as data**, and the model is told to flag instructions in it.
- **A note that contradicts the report is dropped**, for example if it claims another severity or names a CVE that isn't in the report.
- **The API rejects obvious injection phrases** such as "ignore previous instructions".

A note could still be misleading in ways these checks don't catch. To test the note against the 10 adversarial alerts with the real model, run `uv run python -m benchmark.notes`. No results are published yet. The main benchmark doesn't call the model, and the screenshot path isn't covered by either.

---

## Prerequisites

- Docker Desktop
- Python 3.12+
- [uv](https://docs.astral.sh/uv/) package manager
- Anthropic API key, optional, for the analyst's note and screenshots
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
# Set NEO4J_PASSWORD in .env. The API keys are optional.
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
uv run uvicorn api.main:app --port 8080
```

Don't add `--reload` on Windows. It makes uvicorn use an event loop that can't start the MCP servers.

**5. Start frontend (Terminal 2):**
```bash
uv run streamlit run frontend/app.py --server.port 8501
```

Open http://localhost:8501 and choose **Investigate**. If the API runs elsewhere, set `ARGUS_API_URL`.

---

## Host the demo

The [live demo](https://argus-agent.streamlit.app/) runs on [Streamlit Community Cloud](https://share.streamlit.io), because the alert queue needs no other services. To host your own copy, choose this repository, branch `main` and the file `frontend/app.py`. No secrets are needed. Visitors see the start page, the recorded queue and the rating rules. Live investigations need a local installation.

To record the queue again, with the databases running and seeded:

```bash
uv run python -m scripts.record_demo
docker compose stop neo4j
uv run python -m scripts.record_demo graph_offline
docker compose start neo4j
```

---

## Run the benchmark

```bash
# Full 52-alert benchmark, saved to benchmark_results.json
uv run python -m benchmark.runner

# By category
uv run python -m benchmark.runner real
uv run python -m benchmark.runner synthetic adversarial triage

# Test the analyst's note with the real model (one paid call per alert)
uv run python -m benchmark.notes

# Upload to Braintrust
uv run python benchmark/braintrust_upload.py
```

It needs Neo4j and Qdrant with the seed data. It takes about 7 minutes and, apart from the note test, makes no model calls.

---

## Run tests

```bash
# All tests (some modules need ANTHROPIC_API_KEY set; any value works)
uv run pytest tests/ -v

# By phase
uv run pytest tests/phase1/ -v   # MCP server tests
uv run pytest tests/phase3/ -v   # confidence + MITRE tests
uv run pytest tests/phase4/ -v   # benchmark scoring tests
uv run pytest tests/phase5/ -v   # screenshots, analyst's note and web page tests
```

---

## Project structure

```
agent/          LangGraph workflow (5 lookup agents, aggregator, MITRE tagger, analyst's note)
api/            FastAPI alert ingestion + SSE streaming
mcp_servers/    MCP tool servers (NVD, Neo4j, Qdrant, Vision)
frontend/       Streamlit web page and the recorded alert queue
benchmark/      52 alerts, expected answers and scoring
data/           Synthetic attack graph + scan history seed
scripts/        Seeding, health check, demo recording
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

- **Version checks** depend on the inventory in the graph and on NVD's product names. A component that isn't in the inventory is reported as not checked. Fixes that a Linux distribution backports are not recognised, so those findings stay open.
- **Reachability** is based on network paths. It doesn't check whether the vulnerable code or feature is used. A production version would use Semgrep call-graph analysis against the service's source code.
- **Scan history** is matched by service and CVE ID, not by similarity.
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