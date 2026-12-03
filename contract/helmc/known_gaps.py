"""Places where the agent's replies may disagree with agent-rs/openapi.json. Every reply of every test is checked
against the operation's schema; a key here is a regular expression searched in a validation problem, and a matching
problem is tolerated. Empty: the contract and the agent agree. Add an entry only with an issue to remove it.

HELM_CONTRACT_STRICT=1 (the default of run.sh) ignores this list anyway."""
import os
import re

OPENAPI_GAPS = {}

# Query-string parameters that openapi.json would declare `in: path`.
PARAM_GAPS = set()

_COMPILED = [re.compile(k) for k in OPENAPI_GAPS]


def filter_problems(problems):
    if os.environ.get("HELM_CONTRACT_STRICT") == "1":
        return problems
    return [p for p in problems if not any(rx.search(p) for rx in _COMPILED)]
