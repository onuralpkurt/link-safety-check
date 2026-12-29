# Contributing

Keep changes Python-standard-library-only at runtime, local/offline, deterministic, and narrowly scoped. Add synthetic test cases for every new rule. Tests must not contact destinations or use real sensitive URLs. Explain false-positive and false-negative limitations; never imply a clean result certifies safety. Run `python3 -m unittest discover -s tests -v`.
