"""``python -m recon_attack_surface_discovery.app`` entry point."""
import sys

from recon_attack_surface_discovery.app.bootstrap import main

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
