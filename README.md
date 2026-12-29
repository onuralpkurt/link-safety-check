# link-safety-check

A lightweight utility that parses pasted URLs and explains heuristic warning signs. It performs **no DNS lookup, HTTP request, browser launch, or network access**. Python 3.10+; runtime uses only the standard library.

## Run

```sh
python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m link_safety_check.cli 'https://example.org/account'
PYTHONPATH=src python3 -m link_safety_check.cli 'https://user@example.org:22/login'
```

Installable console command: `pip install .` then `link-safety-check 'https://example.org'` (installation tooling may require setuptools). Avoid putting sensitive query strings into shared terminal histories.

Checks include scheme, user information, Unicode/IDNA hostname presentation and limited confusable/lookalike heuristics, IP literal, unusual ports and excessive query length. High-risk results exit 1; others exit 0. A low result is not a safety guarantee: heuristics can miss threats and produce false positives. URL content is not transmitted or saved.
