"""Legacy adapters kept outside domain and infrastructure modules."""
from functools import partial
from recon_attack_surface_discovery.infrastructure.runtime import run_command as _execute
from recon_attack_surface_discovery.ui import Spinner

# The historical shared.run_command API retains the console spinner.
run_command = partial(_execute, progress_factory=Spinner)


def default_console():
    from recon_attack_surface_discovery.ui.adapter import ConsoleAdapter
    return ConsoleAdapter()
