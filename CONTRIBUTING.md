# Contributing to `prompt-shield-guard`

Contributions, new English/Arabic attack vectors, and false-positive reports are welcome!

## Development Setup

```bash
git clone https://github.com/m0shaban/prompt-shield-guard.git
cd prompt-shield-guard
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## Verification Before Opening a PR

```bash
pytest -v
ruff check src tests examples benchmarks
mypy src
python examples/quickstart_guard.py
python benchmarks/run_benchmark.py
```
