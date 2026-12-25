# Contributing

Bug reports and pull requests are welcome.

## Before you open a pull request

1. For a larger change, open an issue first so we can agree on the approach.
2. Add a test that fails without your change.
3. Run the checks:

   ```console
   uv run ruff check . && uv run ruff format --check .
   uv run pytest -n auto
   uv run benchmarks/run.py --no-latency
   ```

If you change what gets detected, add both an attack and a harmless look-alike to
[benchmarks/cases.py](benchmarks/cases.py), and update the numbers in
[benchmarks/README.md](benchmarks/README.md). A rule that stops more attacks but also blocks ordinary
work is often not an improvement.

## Ground rules

- When in doubt, block. A check that fails must never let a message through.
- Say what the tool cannot do. Known gaps belong in the README and the benchmark.
