"""Technical infrastructure: runtime, workspace, configuration, tools, events.

Infrastructure depends on neither the application, the UI nor functional
services — only on ``shared``. Functional services depend on
infrastructure through its public contracts; the application wires them.
"""
