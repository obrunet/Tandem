"""Runs one script for Tandem, normally inside a bubblewrap sandbox without network.

The script reaches the engines only through `bn`, `gh`, `ana`, `ai` and `rag`, whose calls travel
over stdin/stdout to the Rust server.
"""

import json
import os
import resource
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from tandem_common import run_code  # noqa: E402


class CallError(Exception):
    """An engine or Tandem refused a call."""


class Namespace:
    def __init__(self, name, methods, wire):
        self._name, self._methods, self._wire = name, methods, wire

    def __dir__(self):
        return list(self._methods)

    def __getattr__(self, method):
        if method not in self._methods:
            raise AttributeError(f"{self._name} has no {method!r}; it has {', '.join(self._methods)}")
        params = self._methods[method]

        def call(*args, **kwargs):
            if len(args) > len(params):
                raise TypeError(f"{self._name}.{method} takes {', '.join(params) or 'no arguments'}")
            values = dict(zip(params, args))
            for key, value in kwargs.items():
                if key not in params or key in values:
                    raise TypeError(f"{self._name}.{method}: bad argument {key!r}; it takes {', '.join(params)}")
                values[key] = value
            return self._wire({"ns": self._name, "method": method, "args": values})

        call.__name__ = method
        return call


def main():
    wire_out = os.fdopen(os.dup(1), "w", encoding="utf-8")
    os.dup2(2, 1)
    # An own descriptor for the protocol: the script must not read replies through input().
    wire_in = os.fdopen(os.dup(0), "r", encoding="utf-8")
    os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
    limit = 4 << 30
    resource.setrlimit(resource.RLIMIT_AS, (limit, limit))

    def wire(message):
        wire_out.write(json.dumps(message, default=str) + "\n")
        wire_out.flush()
        reply = json.loads(wire_in.readline())
        if not reply["ok"]:
            raise CallError(reply["error"])
        return reply["result"]

    job = json.loads(wire_in.readline())
    sys.path.insert(0, job["skills"])
    scope = {ns: Namespace(ns, methods, wire) for ns, methods in job["api"].items()}
    result = run_code(job["code"], {**scope, "CallError": CallError}, job["timeout"])
    wire_out.write(json.dumps({"done": result}) + "\n")
    wire_out.flush()


if __name__ == "__main__":
    main()
