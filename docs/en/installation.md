# Installation

## Platforms and requirements

The source release supports macOS with Homebrew and Debian/Ubuntu Linux with apt. The Dockerfile uses Debian trixie-slim. The application requires Python 3.10+ and has no mandatory Python package dependencies (`pyproject.toml`). The separate theHarvester runtime uses Python 3.14. Bash, network access to upstream packages/repositories, writable project directories and appropriate installation privileges are required. Native Windows installation is not implemented.

## macOS and Linux

Extract the source release into a clean project directory, preserving executable permissions. On macOS, install Homebrew first. On Linux, use Debian/Ubuntu with apt and sudo privileges (or root). From the project root:

```bash
./install.sh
./install.sh --check-only
./recon-attack-surface-discovery --help
```

The installer installs missing Homebrew formulas (`git`, `go`, `nmap`, `python@3.14`, `uv`) or apt packages (CA certificates, curl, git, Go, build-essential, libpcap-dev, Nmap, Python, venv, tar, unzip). It prepares Go/uv when required, selects Homebrew Python on macOS or a uv-managed Python 3.14 on Linux for theHarvester, and invokes the tool service with `--all`. It does not use the system Python environment for theHarvester dependencies. Tool resolution checks installed candidates and functional readiness, not just filenames. Go tools are retrieved from upstream releases or built from source; theHarvester and SecLists are prepared separately. Runtime files live under `bin/` except system packages and upstream/home configuration.

## Docker

```bash
docker build -t recon-attack-surface-discovery .
docker run --rm recon-attack-surface-discovery --help
docker run --rm -it -v "$PWD/Results:/app/Results" recon-attack-surface-discovery
```

The image runs the project launcher as its entrypoint and defaults to `--help`. The mount retains reports outside the disposable container. Installation occurs during the image build. Do not redistribute bundled upstream components without checking their terms.

## First run and readiness

The launcher without arguments prompts for the target and configuration. `--runtime-info` as the sole argument prints runtime inventory; `install.sh --check-only` audits readiness without requesting installation. The application also resolves required tools before starting its pipeline; missing tools can trigger installation. See [CLI](cli.md).

## Updates and troubleshooting

No automatic project updater or reproducible upstream lockfile is provided. Back up `Results/` and private API configuration; extract a new release separately and run its installer. Upstream tools may change independently because some installs use `latest`.

- Missing Python: install a supported host Python; check the separate Python 3.14 runtime for theHarvester.
- Missing tool: review `--check-only` and installer output; check network access and permissions.
- Missing wordlist: check SecLists or custom wordlist selection.
- Docker output absent: check the volume mount and directory permissions.

<a id="macos-malware-warning"></a>
### macOS malware warning

Stop if Gatekeeper or endpoint protection blocks a tool. Do not disable protection or remove quarantine blindly. Verify the upstream source, provenance and integrity, obtain an approved build or consult your administrator. The code includes quarantine and process-interruption checks; a blocked process is not automatically retried as an ordinary tool failure.

## Licensing

See [LICENSE](../../LICENSE) and [third-party notices](../../THIRD_PARTY_NOTICES.md). The project's MIT license does not relicense downloaded tools or services.
