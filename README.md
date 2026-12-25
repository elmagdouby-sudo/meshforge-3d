# MeshForge 3D

**Interactive 3D Multi-Agent Coding Orchestrator, Parallel DAG Scheduler & Python AST Security Reviewer**

Built for **ForgeHacks December 2026** (*AI that solves real problems* — targeting **Overall** & **The Vixentio Multi-Agent Coding Prize**).

## What MeshForge 3D Does

MeshForge 3D coordinates **5 specialized coding agents** (`ArchitectAgent`, `SecurityAgent`, `QualityAgent`, `TestAgent`, and `RefactorAgent`) over a **Kahn topological DAG scheduler** to audit real Python pull requests in parallel waves:

- **Interactive 3D Topology Visualizer:** Real-time 3D perspective canvas where you can drag and orbit the 5-agent graph, watching telemetry packets pulse across parallel waves and seeing nodes shift color live as agents pass, warn, or block a PR.
- **Zero-Dependency Python 3.12 AST Auditor (`meshforge/engine.py`):** Parses real Python code via `ast.parse()` to catch `eval`/`exec` RCE, `subprocess(..., shell=True)`, `os.system()`, SQL string interpolation, hardcoded AWS/OpenAI/GitHub secrets, bare `except:`, mutable default arguments, and high cyclomatic complexity.
- **Parallel Wave Speedup:** Automatically schedules independent agents (`SecurityAgent`, `QualityAgent`, `TestAgent`) concurrently in Wave 2 before feeding results into `RefactorAgent` consensus in Wave 3 (`1.76x` simulated wave speedup).
- **Automated Unit-Test Synthesis:** `TestAgent` generates runnable `unittest` test stubs directly from discovered AST function signatures.

## Quickstart

```bash
python -m unittest discover -s tests -v
python -m meshforge.server 8766
```

Open `http://127.0.0.1:8766` (or the live zero-server GitHub Pages console!).

## Tools & AI Disclosure

- Built with Python 3.12 (standard library `ast`, `collections`, `http.server`, `unittest`), HTML5 3D Canvas, CSS3, and Vanilla JavaScript.
- AI assistance: Google Gemini / Antigravity AI coding assistant assisted with code authoring and documentation; Microsoft Edge Neural TTS was used for demo narration. All unit tests and live demos were verified locally.

## License

MIT License.
