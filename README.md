# Bastion

**A local-first, constitution-bound security intelligence for a single machine and
its private network.**

Bastion watches ports, processes, container CVEs, and the activity of the AI
agents running on the host — including itself. It runs entirely on local
hardware against a local language model. Nothing leaves the machine. Every finding
is evidence-cited, reviewable, reversible, and **advise-only** — Bastion never
mutates the system it observes.

Read the story of how and why it was built:
<https://talkingrock.ai/blog/building-bastion/> · Product page:
<https://talkingrock.ai/bastion/>

---

## Principles

Bastion is governed by a ratified charter (`the Bastion Constitution`) whose
git-blob SHA is recorded on every finding it produces. The load-bearing articles:

- **Grounded in fact, or silent** — every finding cites concrete evidence (event
  ID, PID, port, hash, timestamp). A plausible narrative is not a finding.
- **Advise-only** — no network-blocking, no service-stopping, no remediation path
  exists in code; the test suite enforces this.
- **Local inference** — analysis runs against a local model; there are zero
  cloud-LLM provider references in the analysis path.
- **The world breathes** — severity is ranked and the mundane is batched;
  human attention is the scarcest resource Bastion protects.
- **Transparency and sovereignty** — every judgment, baseline, and rule is
  visible, editable, and overridable by the operator.

## The four pillars

| Pillar | What it does |
|--------|--------------|
| **Host** | Port-map + process collector samples every 60s, learns a baseline, flags deviations. |
| **AI activity** | Reads local AI-agent transcripts; flags cloud egress, secrets-path access, sub-agent spawns, and network commands. |
| **Container CVEs** | Daily scan of local images; surfaces only high/critical vulnerabilities that have a fix available. |
| **Fleet ingest** | Pulls read-only, token-authenticated event spools from other trusted hosts; the daemon never opens itself to the network. |

## Architecture

- `daemon.py` — Flask + APScheduler daemon, **bound to `127.0.0.1` only**.
  Exposes `/health`, `/metrics` (Prometheus), and `/findings`. Runs the collectors
  on a schedule.
- `collector.py` — host port-map / process collector.
- `ai_collector.py`, `classify.py`, `analyzer.py` — the AI-activity pillar: ingest
  transcripts, classify risk flags, and analyze events against the constitution
  using a local model.
- `trivy_collector.py` — container-CVE pillar.
- `liveness_collector.py` — critical-service + disk health findings.
- `remote_collector.py` — fleet-ingest pull client (disabled by default).
- `remote-agents/` — the read-only spool agents deployed to other hosts.
- `digest.py` — periodic digest of findings.
- `mcp_server.py` — an MCP server exposing recent events and findings to a
  local agent.
- `writer.py` / `db.py` — persistence.
- `severity_rules.py` — severity ranking.

## Design constraints

- **Loopback-only.** The daemon binds `127.0.0.1`, never `0.0.0.0`.
- **Advise-only.** No system-mutation code paths; enforced by tests.
- **Local LLM only.** No cloud-LLM providers in the analysis path.
- **Pull, not push, for fleet ingest.** Remote hosts cannot spoof their own
  source label, and the daemon never exposes itself to collect.

## Configuration

Bastion is configured via environment variables, each with a safe default for a
fresh checkout:

| Variable | Purpose | Default |
|----------|---------|---------|
| `BASTION_PORT` | daemon health/metrics port | `5007` |
| `BASTION_OLLAMA_URL` | local Ollama endpoint | `http://127.0.0.1:11434` |
| `BASTION_CONSTITUTION_PATH` | path to the Bastion Constitution markdown | `./constitution.md` |
| `BASTION_REGISTRY_PATH` | path to the expected-service registry YAML | `./registry.yaml` |
| `BASTION_DIGEST_RECIPIENT` | digest email recipient | `""` (disabled) |
| `BASTION_DIGEST_SENDER` | digest email From address | `bastion@localhost` |
| `BASTION_BASE_DIR` | base directory for `bastion.db` / `bastion-archive.db` | `~/dev/bastion` |

## Running

Bastion is designed to run as a systemd service (`bastion.service`) with a
companion digest timer (`bastion-digest.timer`) and liveness timer
(`bastion-liveness.timer`). It expects a local model runtime reachable on
loopback for the analysis pillar.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python3 daemon.py --init-only   # initialize databases, exit 0
.venv/bin/python3 daemon.py                # start the daemon on 127.0.0.1:5007
```

## Tests

```bash
.venv/bin/python3 -m pytest
```

The suite includes contract tests that fail the build if advise-only or
loopback-only constraints are violated, and contract tests for the remote spool
agents.

## Status

Actively developed. Runs a monitored fleet of a Linux server plus additional
trusted hosts. Fallible by design and honest about it — its authority comes not
from confidence but from evidence.

## License

MIT — see [LICENSE](LICENSE).
