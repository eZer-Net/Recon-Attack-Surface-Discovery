# Recon-Attack-Surface-Discovery

<img width="1672" height="1003" alt="preview-recon-final" src="https://github.com/user-attachments/assets/34044e4d-84fe-4bc1-9e12-3712fad883a9" />



Recon-Attack-Surface-Discovery is a cross-platform CLI tool for automated attack surface discovery.

By combining passive and active reconnaissance techniques, the tool discovers related domains, subdomains, IP addresses, network services, and web resources from a single initial web asset, building a unified view of an organization's infrastructure.

Results are exported as structured JSON for Pentester Dashboard, while discovered URLs and diagnostic data are stored in separate reports.

## Quick Start

Extract the release archive into a clean directory. On macOS (Homebrew) or Debian/Ubuntu (apt), install the dependencies and launch the application:

```bash
./install.sh
./recon-attack-surface-discovery
```

Docker is also supported. For more details, see [Installation](docs/en/installation.md).

## Why This Project Exists

Time is one of the most valuable resources a penetration tester has. The ability to manage it effectively directly influences the depth of an assessment, the number of vulnerabilities discovered, and earning potential.

A penetration tester's job is to investigate, analyze, and uncover vulnerabilities — not to spend hours performing repetitive tasks, processing fragmented results, and manually correlating data.

Recon-Attack-Surface-Discovery brings multiple infrastructure reconnaissance techniques together into a single, reproducible pipeline, transforming fragmented data into a structured representation of the attack surface, ready for further analysis.

**Automate routine tasks, not thinking. Spend time finding vulnerabilities, not preparing to find them.**

## Documentation

- [English](docs/en/README.md)
- [Русский](docs/ru/README.md)

## Pentester Dashboard

Recon is part of the [Pentester Dashboard](https://github.com/eZer-Net/pentester-dashboard) ecosystem and is responsible for initial attack surface discovery.

Import the generated Recon JSON into the Dashboard to visualize infrastructure, explore relationships between assets, and use the collected data for further security assessment.

## License

Recon-Attack-Surface-Discovery is distributed under the [MIT License](LICENSE).

Third-party tools and services are independent projects governed by their respective licenses.

For more details, see [Third-Party Notices](THIRD_PARTY_NOTICES.md).
