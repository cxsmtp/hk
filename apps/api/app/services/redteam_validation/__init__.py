"""Red team and continuous control validation.

Test an AI system as it is actually used (its model, its application or harness, and the Hawk controls around it),
compare what each control did with the outcome agreed for it, re-run regularly and after changes, and show what
passed, what failed and which controls stopped working as expected.

- ``attack_library``: the output-control attack pack (simulation_catalog/output_controls.json): prompts, retrieved
  passages, tool outputs, canary tokens and the worst-case answer a replay feeds the output checks. Pure (no database).
- ``targets``: test targets and their adapters (hawk_gateway in-process, http_app over the network, mcp_server
  in-process), the SSRF guard and the bridge to the output-check engine.
- ``expectations``: the versioned control expectation matrix.
- ``fingerprint``: the versions a run tests, and the change trigger (``notify_ai_system_changed``).
- ``runs``: running a pack, per-control verdicts, run-to-run comparison, regressions, alerts and signed evidence.
- ``schedules``: daily / weekly / on-change re-runs and the beat task's work.

This package's ``__init__`` imports nothing so the pure catalogue code can import ``attack_library`` cheaply.
"""
