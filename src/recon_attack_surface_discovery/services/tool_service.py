from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from recon_attack_surface_discovery.infrastructure.configuration import APT_FALLBACK_PACKAGES, THEHARVESTER_REPO_URL, TOOL_SPECS
from recon_attack_surface_discovery.infrastructure.workspace import BIN_DIR, SECLISTS_DIR, GENERATED_WORDLISTS_DIR, THEHARVESTER_DIR
from recon_attack_surface_discovery.shared.errors import InstallError, ToolInterruptedError, PipelineError
from recon_attack_surface_discovery.infrastructure.runtime import check_tool_interruption, is_debian_like, is_macos
from recon_attack_surface_discovery.shared.contracts import ConsolePort
from recon_attack_surface_discovery.shared.models import RunConfig
from recon_attack_surface_discovery.infrastructure.install import download_latest_release_binary
from recon_attack_surface_discovery.infrastructure.runtime_guard import check_macos_quarantine


# Presentation is injected; process infrastructure does not import UI.
def run_command(*args, **kwargs):
    # Patch-compatible legacy entry; the application supplies a command runner.
    from recon_attack_surface_discovery.compatibility import run_command as legacy_runner
    return legacy_runner(*args, **kwargs)

THEHARVESTER_API_ENV_MAP: Dict[str, Dict[str, List[str]]] = {
    "bevigil": {"key": ["THEHARVESTER_BEVIGIL_KEY"]},
    "binaryedge": {"key": ["THEHARVESTER_BINARYEDGE_KEY"]},
    "bitbucket": {"key": ["THEHARVESTER_BITBUCKET_KEY"]},
    "brave": {"key": ["THEHARVESTER_BRAVE_KEY"]},
    "builtwith": {"key": ["THEHARVESTER_BUILTWITH_KEY"]},
    "censys": {
        "id": ["THEHARVESTER_CENSYS_ID"],
        "secret": ["THEHARVESTER_CENSYS_SECRET"],
        "key": ["THEHARVESTER_CENSYS_KEY"],
    },
    "criminalip": {"key": ["THEHARVESTER_CRIMINALIP_KEY", "THEHARVESTER_CRIMINAL_IP_KEY"]},
    "dehashed": {"key": ["THEHARVESTER_DEHASHED_KEY"]},
    "dnsdumpster": {"key": ["THEHARVESTER_DNSDUMPSTER_KEY"]},
    "dymo": {"key": ["THEHARVESTER_DYMO_KEY"]},
    "fofa": {"key": ["THEHARVESTER_FOFA_KEY"], "email": ["THEHARVESTER_FOFA_EMAIL"]},
    "fullhunt": {"key": ["THEHARVESTER_FULLHUNT_KEY"]},
    "github": {"key": ["THEHARVESTER_GITHUB_KEY", "THEHARVESTER_GITHUB_TOKEN"]},
    "github-code": {"key": ["THEHARVESTER_GITHUB_CODE_KEY", "THEHARVESTER_GITHUB_TOKEN"]},
    "haveibeenpwned": {"key": ["THEHARVESTER_HIBP_KEY", "THEHARVESTER_HAVEIBEENPWNED_KEY"]},
    "hunter": {"key": ["THEHARVESTER_HUNTER_KEY"]},
    "hunterhow": {"key": ["THEHARVESTER_HUNTERHOW_KEY"]},
    "intelx": {"key": ["THEHARVESTER_INTELX_KEY"]},
    "leakix": {"key": ["THEHARVESTER_LEAKIX_KEY"]},
    "leaklookup": {"key": ["THEHARVESTER_LEAKLOOKUP_KEY"]},
    "netlas": {"key": ["THEHARVESTER_NETLAS_KEY"]},
    "onyphe": {"key": ["THEHARVESTER_ONYPHE_KEY"]},
    "pentesttools": {"key": ["THEHARVESTER_PENTESTTOOLS_KEY", "THEHARVESTER_PENTEST_TOOLS_KEY"]},
    "projecdiscovery": {"key": ["THEHARVESTER_PROJECTDISCOVERY_KEY", "THEHARVESTER_PROJECT_DISCOVERY_KEY"]},
    "projectdiscovery": {"key": ["THEHARVESTER_PROJECTDISCOVERY_KEY", "THEHARVESTER_PROJECT_DISCOVERY_KEY"]},
    "rocketreach": {"key": ["THEHARVESTER_ROCKETREACH_KEY"]},
    "securityTrails": {"key": ["THEHARVESTER_SECURITYTRAILS_KEY", "THEHARVESTER_SECURITY_TRAILS_KEY"]},
    "shodan": {"key": ["THEHARVESTER_SHODAN_KEY"]},
    "tomba": {"key": ["THEHARVESTER_TOMBA_KEY"]},
    "venacus": {"key": ["THEHARVESTER_VENACUS_KEY"]},
    "virustotal": {"key": ["THEHARVESTER_VIRUSTOTAL_KEY", "THEHARVESTER_VT_KEY"]},
    "whoisxml": {"key": ["THEHARVESTER_WHOISXML_KEY"]},
    "windvane": {"key": ["THEHARVESTER_WINDVANE_KEY"]},
    "zoomeye": {"key": ["THEHARVESTER_ZOOMEYE_KEY"]},
}


class ToolService:
    """Checks required binaries/repos, installs missing tools, and returns executable paths."""

    def __init__(self, display: Optional[ConsolePort] = None, command_runner: Optional[Any] = None):
        self._display = display
        self._command_runner = command_runner

    @property
    def display(self) -> ConsolePort:
        if self._display is None:
            # Historical constructor compatibility; normal app wiring injects this.
            from recon_attack_surface_discovery.compatibility import default_console
            self._display = default_console()
        return self._display

    def execute_command(self, *args, **kwargs):
        runner = self._command_runner if self._command_runner is not None else run_command
        return runner(*args, **kwargs)

    def selected_tool_names(self, run_config: Optional[RunConfig] = None) -> List[str]:
        tools = ["theharvester", "httpx", "cdncheck", "nmap"]
        if run_config and run_config.dns_bruteforce_enabled:
            tools.append("gobuster")
        return tools

    def print_tools_catalog(self, run_config: Optional[RunConfig] = None) -> None:
        lines: List[Any] = [self.display.section("Tools")]
        lines.extend(f"{self.display.sub_indent}{name}" for name in self.selected_tool_names(run_config))
        lines.append("")
        lines.append(self.display.section("Sources"))
        lines.append(f"{self.display.sub_indent}Certificate Transparency (crt.sh HTTP API)")
        if run_config and run_config.dns_bruteforce_enabled and run_config.dns_bruteforce_profile != "custom":
            lines.append(f"{self.display.sub_indent}SecLists DNS wordlists")
        self.display.write("REQUIRED TOOLS", lines)

    def ensure_required_tools_installed(self, run_config: Optional[RunConfig] = None) -> Dict[str, str]:
        required_tools = self.selected_tool_names(run_config)
        resolved: Dict[str, str] = {}
        missing: List[str] = []
        check_lines: List[str] = []

        for tool_name in required_tools:
            existing = self.resolve_tool(tool_name)
            if existing:
                resolved[tool_name] = existing
                check_lines.append(f"{self.display.success_mark} {tool_name:<12} {existing} | {self.probe_tool(tool_name, existing)[1]}")
            else:
                missing.append(tool_name)
                check_lines.append(f"{self.display.error_mark} {tool_name:<12} {self.tool_failure_detail(tool_name)}")
        self.display.write("TOOLS CHECK", check_lines)

        if missing:
            self.display.write("TOOLS INSTALL", [self.display.section("Missing"), *[f"{self.display.sub_indent}{tool_name}" for tool_name in missing]])
            failures = []
            for tool_name in missing:
                try:
                    self.install_tool(tool_name)
                    existing = self.resolve_tool(tool_name)
                    if not existing:
                        raise InstallError(self.tool_failure_detail(tool_name))
                    resolved[tool_name] = existing
                    self.display.write("TOOL INSTALLED", [f"{self.display.success_mark} {tool_name}: {existing} | {self.probe_tool(tool_name, existing)[1]}"])
                except ToolInterruptedError:
                    raise
                except (PipelineError, OSError, subprocess.SubprocessError) as exc:
                    failures.append(tool_name)
                    self.display.write("TOOL INSTALL FAILED", [f"tool: {tool_name}", *str(exc).splitlines()])
            if failures:
                raise InstallError("Failed to prepare required tools: " + ", ".join(failures))

        self.display.write("TOOLS READY", [f"{self.display.success_mark} {tool_name:<12} {resolved[tool_name]} | {self.probe_tool(tool_name, resolved[tool_name])[1]}" for tool_name in required_tools])
        return resolved

    def ensure_dns_wordlist(self, run_config: RunConfig) -> Optional[Path]:
        if not run_config.dns_bruteforce_enabled:
            return None
        if run_config.dns_bruteforce_profile == "custom":
            path = Path(str(run_config.dns_wordlist_path)).expanduser().resolve()
            if not path.is_file():
                raise InstallError(f"Custom DNS wordlist does not exist: {path}")
            return path

        self.ensure_seclists_installed()
        profiles = {
            "small": ("Discovery/DNS/subdomains-top1million-5000.txt", 5000),
            "medium": ("Discovery/DNS/subdomains-top1million-20000.txt", 20000),
            "large": ("Discovery/DNS/subdomains-top1million-110000.txt", 110000),
        }
        source_rel, limit = profiles[run_config.dns_bruteforce_profile]
        source = SECLISTS_DIR / source_rel
        if not source.is_file():
            raise InstallError(f"SecLists source wordlist is missing: {source}")
        GENERATED_WORDLISTS_DIR.mkdir(parents=True, exist_ok=True)
        target = GENERATED_WORDLISTS_DIR / f"subdomains-{run_config.dns_bruteforce_profile}.txt"
        entries: List[str] = []
        seen: set[str] = set()
        for raw_line in source.read_text(encoding="utf-8", errors="ignore").splitlines():
            value = raw_line.strip().lower().rstrip(".")
            if not value or value.startswith("#") or value in seen:
                continue
            seen.add(value)
            entries.append(value)
            if len(entries) >= limit:
                break
        if not entries:
            raise InstallError(f"SecLists wordlist is empty: {source}")
        target.write_text("\n".join(entries) + "\n", encoding="utf-8")
        preview = ", ".join(entries[:10])
        self.display.write(
            "DNS WORDLIST READY",
            [
                f"profile : {run_config.dns_bruteforce_profile}",
                f"source  : {source}",
                f"file    : {target}",
                f"entries : {len(entries)}",
                f"first   : {preview}",
            ],
        )
        return target

    def ensure_seclists_installed(self) -> None:
        marker = SECLISTS_DIR / "Discovery" / "DNS"
        if all((marker / f"subdomains-top1million-{n}.txt").is_file() and (marker / f"subdomains-top1million-{n}.txt").stat().st_size for n in (5000, 20000, 110000)):
            return
        git_bin = shutil.which("git")
        if not git_bin:
            raise InstallError("SecLists installation requires git")
        SECLISTS_DIR.parent.mkdir(parents=True, exist_ok=True)
        # GENERATED_WORDLISTS_DIR lives inside SECLISTS_DIR: preserve
        # previously generated wordlists across the re-clone. Without
        # this, the rmtree below destroyed them — and a failed re-clone
        # left the project with neither the clone nor the wordlists.
        preserved: Optional[Path] = None
        if GENERATED_WORDLISTS_DIR.is_dir():
            preserved = SECLISTS_DIR.parent / (GENERATED_WORDLISTS_DIR.name + "-preserved")
            if preserved.exists():
                shutil.rmtree(preserved)
            shutil.move(str(GENERATED_WORDLISTS_DIR), str(preserved))
        try:
            if SECLISTS_DIR.exists():
                shutil.rmtree(SECLISTS_DIR)
            self.execute_command(
                [git_bin, "clone", "--depth", "1", "--filter=blob:none", "--sparse",
                 "https://github.com/danielmiessler/SecLists.git", str(SECLISTS_DIR)],
                label="download SecLists metadata",
                check=True,
                timeout=1800,
                show_spinner=True,
            )
            self.execute_command(
                [git_bin, "sparse-checkout", "set", "Discovery/DNS"],
                label="download SecLists DNS wordlists",
                cwd=SECLISTS_DIR,
                check=True,
                timeout=1800,
                show_spinner=True,
            )
        finally:
            if preserved is not None and preserved.is_dir():
                if GENERATED_WORDLISTS_DIR.exists():
                    shutil.rmtree(GENERATED_WORDLISTS_DIR)
                shutil.move(str(preserved), str(GENERATED_WORDLISTS_DIR))

    def probe_tool(self, name: str, path: str) -> tuple[bool, str]:
        if name == "gobuster":
            check_macos_quarantine(Path(path))
            # New urfave CLI uses --version; older Cobra builds use version.
            failures = []
            for args in (["--version"], ["version"]):
                try:
                    result = subprocess.run([path, *args], capture_output=True, text=True, timeout=45)
                except (OSError, subprocess.SubprocessError) as exc:
                    return False, str(exc)
                output = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", result.stdout + "\n" + result.stderr)
                match = re.search(r"(?im)^\s*(?:gobuster(?:\s+version)?\s*:?\s*)?v?\d+\.\d+(?:\.\d+)?[^\n]*$", output)
                fatal = re.search(r"(?i)unknown (?:flag|command)|no help topic|command not found|traceback|error while loading", output)
                if result.returncode == 0 and match and not fatal:
                    return True, match.group(0).strip()[:250]
                failures.append(f"{' '.join(args)}: exit {result.returncode}; {output.strip()[-400:] or 'no output'}")
            return False, " | ".join(failures)
        args = {"theharvester": ["-h"], "httpx": ["-version"],
                "cdncheck": ["-version"], "nmap": ["--version"]}
        executable = Path(path)
        if name == "theharvester" and executable.is_dir():
            if is_macos():
                self.verify_macos_venv_origin(executable)
            executable = executable / ".venv/bin/theHarvester"
        else:
            check_macos_quarantine(executable)
        try:
            result = subprocess.run([str(executable), *args[name]], cwd=path if Path(path).is_dir() else None,
                                    capture_output=True, text=True, timeout=45)
        except PermissionError as exc:
            if name == "theharvester":
                raise ToolInterruptedError(f"Permission denied for {executable}. Check OS security logs before retrying.") from exc
            return False, str(exc)
        except (OSError, subprocess.SubprocessError) as exc:
            return False, str(exc)
        if name == "theharvester":
            check_tool_interruption(result.returncode, str(executable))
        output = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", result.stdout + "\n" + result.stderr)
        low = output.lower()
        tokens = {"theharvester": ("theharvester", "usage:"), "httpx": ("current version", "projectdiscovery"),
                  "cdncheck": ("current version", "cdncheck"), "nmap": ("nmap version",)}
        fatal = any(x in low for x in ("traceback (most recent call last)", "modulenotfounderror", "error while loading shared libraries", "unknown flag", "command not found"))
        identity = any(x in low for x in tokens[name])
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        summary = next((line for line in lines if re.search(r"\b(version|v?\d+\.\d+)\b", line, re.I)), lines[0] if lines else "no output")
        if name == "theharvester" and Path(path).is_dir() and not fatal and result.returncode == 0 and identity:
            try:
                meta = subprocess.run([str(Path(path) / ".venv/bin/python"), "-c", "from importlib.metadata import version; print(version('theHarvester'))"], capture_output=True, text=True, timeout=15)
                check_tool_interruption(meta.returncode, str(Path(path) / ".venv/bin/python"))
                if meta.returncode == 0:
                    summary = f"{meta.stdout.strip()} | help check passed"
            except (OSError, subprocess.SubprocessError):
                pass
        return bool(result.returncode == 0 and identity and not fatal), summary[:250]

    def tool_candidates(self, tool_name: str) -> List[str]:
        if tool_name == "theharvester":
            candidates = [str(THEHARVESTER_DIR)] if self.is_theharvester_source_dir(THEHARVESTER_DIR) else []
            candidates += [shutil.which(name) for name in ("theHarvester", "theharvester")]
        else:
            binary = "nmap" if tool_name == "nmap" else TOOL_SPECS[tool_name]["binary"]
            candidates = [str(BIN_DIR / binary), shutil.which(binary)]
        return list(dict.fromkeys(path for path in candidates if path and Path(path).exists()))

    def tool_failure_detail(self, tool_name: str) -> str:
        candidates = self.tool_candidates(tool_name)
        if not candidates:
            return "not found"
        return " | ".join(f"{path}: {self.probe_tool(tool_name, path)[1]}" for path in candidates)

    def resolve_tool(self, tool_name: str) -> Optional[str]:
        for path in self.tool_candidates(tool_name):
            valid, _ = self.probe_tool(tool_name, path)
            if valid:
                return path
        return None

    def is_theharvester_source_dir(self, path: Path) -> bool:
        if not path.is_dir():
            return False
        # Legacy source layout had root-level theHarvester.py. Current releases use
        # a pyproject entrypoint in the installed virtual environment.
        return (path / "theHarvester.py").is_file() or (path / "pyproject.toml").is_file()

    def install_tool(self, tool_name: str) -> None:
        if tool_name == "theharvester":
            self.install_theharvester_from_source()
            return

        if tool_name == "nmap":
            self.install_nmap()
            return

        spec = TOOL_SPECS[tool_name]
        # Use the same readiness check before accepting any install method.
        if download_latest_release_binary(spec["repo"], spec["binary"]):
            valid, detail = self.probe_tool(tool_name, str(BIN_DIR / spec["binary"]))
            if valid:
                return
            self.display.write("RELEASE CHECK FAILED", [f"tool: {tool_name}", f"reason: {detail}", "fallback: Go"])
        else:
            self.display.write("RELEASE UNAVAILABLE", [f"tool: {tool_name}", "fallback: Go"])

        self.ensure_go_fallback_prerequisites()
        go_bin = shutil.which("go")
        if not go_bin:
            raise InstallError(f"Unable to install {tool_name}: no downloadable binary and Go not found")

        env = os.environ.copy()
        env["GOBIN"] = str(BIN_DIR)
        env["GOTOOLCHAIN"] = "auto"
        self.execute_command(
            [go_bin, "install", "-v", spec["go_install"]],
            label=f"install {tool_name} via go",
            env=env,
            check=True,
            timeout=1800,
            show_spinner=True,
        )

    def install_theharvester_from_source(self) -> None:
        self.ensure_theharvester_prerequisites()
        git_bin = shutil.which("git")
        if not git_bin:
            raise InstallError("Unable to install theHarvester: git is not available")

        if THEHARVESTER_DIR.exists() and not self.is_theharvester_source_dir(THEHARVESTER_DIR):
            shutil.rmtree(THEHARVESTER_DIR)
        if not THEHARVESTER_DIR.exists():
            self.execute_command(
                [git_bin, "clone", THEHARVESTER_REPO_URL, str(THEHARVESTER_DIR)],
                label="git clone theHarvester",
                check=True,
                timeout=1800,
                show_spinner=True,
            )

        if not self.is_theharvester_source_dir(THEHARVESTER_DIR):
            raise InstallError(
                "theHarvester source tree is incomplete after clone: "
                f"{THEHARVESTER_DIR}. Expected pyproject.toml or legacy theHarvester.py"
            )

        self.bootstrap_theharvester_python_env(THEHARVESTER_DIR)

    def ensure_theharvester_prerequisites(self) -> None:
        if is_macos():
            brew = shutil.which("brew")
            if not brew:
                raise InstallError("Homebrew is required on macOS: https://brew.sh")
            missing = [formula for formula in ("git", "python@3.14", "uv")
                       if subprocess.run([brew, "list", "--versions", formula], capture_output=True, timeout=30).returncode != 0]
            if missing:
                self.execute_command([brew, "install", *missing], label="brew install theHarvester prerequisites", check=True, timeout=1800, show_spinner=True)
            return
        if shutil.which("git") and (shutil.which("uv") or os.environ.get("RECON_HARVESTER_PYTHON") or shutil.which("python3.14")):
            return
        if is_debian_like():
            sudo_prefix = ["sudo"] if hasattr(os, "geteuid") and os.geteuid() != 0 and shutil.which("sudo") else []
            self.execute_command(sudo_prefix + ["apt-get", "update"], label="apt update", check=True, timeout=1800, show_spinner=True)
            self.execute_command(
                sudo_prefix + ["apt-get", "install", "-y", "git", "python3", "python3-venv", "python3-pip"],
                label="apt install theHarvester prerequisites",
                check=True,
                timeout=1800,
                show_spinner=True,
            )
            return
        raise InstallError("Missing git/python3 prerequisites. Install them with your system package manager and rerun the pipeline.")

    def homebrew_python_path(self) -> Path:
        """Resolve the formula path without executing a virtual environment."""
        brew = shutil.which("brew")
        if brew:
            result = subprocess.run([brew, "--prefix", "python@3.14"], capture_output=True, text=True, timeout=15)
            if result.returncode == 0 and result.stdout.strip():
                candidate = Path(result.stdout.strip()) / "bin" / "python3.14"
                if candidate.is_file():
                    return candidate
        raise InstallError("Homebrew Python 3.14 is required on macOS. Run brew install python@3.14 on an approved host.")

    def verify_macos_venv_origin(self, repo_dir: Path) -> None:
        """Reject mismatched environments without executing or replacing them."""
        venv = repo_dir / ".venv"
        if not venv.exists() and not venv.is_symlink():
            return
        expected = self.homebrew_python_path().resolve()
        interpreter = venv / "bin" / "python"
        config = venv / "pyvenv.cfg"
        home = None
        if config.is_file():
            for line in config.read_text(encoding="utf-8", errors="replace").splitlines():
                key, sep, value = line.partition("=")
                if sep and key.strip() == "home":
                    home = Path(value.strip()).resolve()
                    break
        if (not venv.is_symlink() and interpreter.is_file()
                and interpreter.resolve() == expected
                and home is not None
                and (home == expected.parent or (home / "python3.14").resolve() == expected)):
            check_macos_quarantine(venv)
            return
        raise InstallError("Existing theHarvester environment does not match Homebrew Python 3.14. "
                           "It has not been executed or modified. Preserve it for security review; "
                           "use a separately approved clean installation after review.")

    def theharvester_python(self) -> str:
        """Choose Homebrew on macOS, and retain the Linux runtime selection."""
        if is_macos():
            candidate = self.homebrew_python_path()
            result = subprocess.run([str(candidate), "-I", "-S", "-c", "import sys; assert sys.version_info[:2] == (3,14)"], capture_output=True, timeout=15)
            if result.returncode != 0:
                raise InstallError("Homebrew Python 3.14 failed its version check.")
            return str(candidate)
        candidates = [os.environ.get("RECON_HARVESTER_PYTHON")]
        uv = shutil.which("uv")
        if uv:
            result = subprocess.run([uv, "python", "find", "--managed-python", "3.14"], capture_output=True, text=True, timeout=30)
            if result.returncode == 0:
                candidates.append(result.stdout.strip())
        candidates.extend([sys.executable, shutil.which("python3.14")])
        candidates.append(shutil.which("python3"))
        for python in filter(None, candidates):
            try:
                result = subprocess.run(
                    [python, "-c", "import sys; assert sys.version_info[:2] == (3, 14)"],
                    capture_output=True, timeout=15,
                )
                if result.returncode == 0:
                    return python
            except (OSError, subprocess.TimeoutExpired):
                continue
        raise InstallError(
            "theHarvester requires Python 3.14 for reliable native dependencies. "
            "On macOS run 'brew install python@3.14'; on Linux install python3.14."
        )

    def bootstrap_theharvester_python_env(self, repo_dir: Path) -> None:
        if is_macos():
            self.verify_macos_venv_origin(repo_dir)
        python_bin = self.theharvester_python()
        venv_dir = repo_dir / ".venv"
        venv_python = venv_dir / "bin" / "python"
        entrypoint = venv_dir / "bin" / "theHarvester"
        if venv_python.is_file() and entrypoint.is_file():
            check = subprocess.run(
                [str(venv_python), "-c", "import sys; import theHarvester; assert sys.version_info[:2] == (3,14)"],
                capture_output=True, timeout=30,
            )
            check_tool_interruption(check.returncode, str(venv_python))
            if check.returncode == 0 and self.probe_tool("theharvester", str(repo_dir))[0]:
                return

        # Interrupted pip installs and copied venvs are not portable between hosts.
        if venv_dir.exists():
            if is_macos():
                raise InstallError("Existing theHarvester environment failed readiness checks; preserved for review.")
            shutil.rmtree(venv_dir)

        uv_bin = shutil.which("uv")
        if uv_bin:
            self.execute_command(
                [uv_bin, "sync", "--python", python_bin, "--no-dev",
                 *(["--no-managed-python", "--no-python-downloads"] if is_macos() else []),
                 *(["--locked"] if (repo_dir / "uv.lock").is_file() else [])],
                label="uv sync theHarvester (Python 3.14)", cwd=repo_dir,
                check=True, timeout=1800, show_spinner=True,
            )
        else:
            self.execute_command(
                [python_bin, "-m", "venv", ".venv"],
                label="create theHarvester Python 3.14 venv", cwd=repo_dir,
                check=True, timeout=600, show_spinner=True,
            )
            pip_bin = venv_dir / "bin" / "python"
            self.execute_command(
                [str(pip_bin), "-m", "pip", "install", "--prefer-binary", "."],
                label="pip install theHarvester package", cwd=repo_dir,
                check=True, timeout=1800, show_spinner=True,
            )
        if is_macos():
            self.verify_macos_venv_origin(repo_dir)
        if not entrypoint.is_file():
            raise InstallError(f"theHarvester entrypoint was not installed: {entrypoint}")

    def configure_theharvester_api_keys_from_env(self, tool_path: str) -> List[str]:
        api_keys = self.collect_theharvester_api_keys_from_env()
        if not api_keys:
            self.display.write("THEHARVESTER API", ["env-keys : not found", "status   : continue with public/free sources"])
            return []

        yaml_text = self.render_api_keys_yaml(api_keys)
        paths = self.api_key_target_paths(tool_path)
        for path in paths:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(yaml_text, encoding="utf-8")
            try:
                path.chmod(0o600)
            except OSError:
                pass

        configured_sources = sorted(api_keys.keys(), key=str.lower)
        self.display.write(
            "THEHARVESTER API",
            [
                f"env-keys : {len(configured_sources)} source(s)",
                f"sources  : {', '.join(configured_sources)}",
                *[f"file     : {path}" for path in paths],
            ],
        )
        return configured_sources

    def collect_theharvester_api_keys_from_env(self) -> Dict[str, Dict[str, str]]:
        configured: Dict[str, Dict[str, str]] = {}

        raw_json = os.environ.get("THEHARVESTER_API_KEYS_JSON", "").strip()
        if raw_json:
            try:
                parsed = json.loads(raw_json)
            except json.JSONDecodeError as exc:
                raise InstallError(f"THEHARVESTER_API_KEYS_JSON is not valid JSON: {exc}") from exc
            if isinstance(parsed, dict):
                for source, fields in parsed.items():
                    if isinstance(source, str) and isinstance(fields, dict):
                        clean_fields = {str(k): str(v) for k, v in fields.items() if str(v).strip()}
                        if clean_fields:
                            configured[source] = clean_fields

        for source, fields in THEHARVESTER_API_ENV_MAP.items():
            source_fields = configured.setdefault(source, {})
            for field_name, env_names in fields.items():
                if field_name in source_fields and source_fields[field_name]:
                    continue
                value = self.first_env_value(env_names)
                if value:
                    source_fields[field_name] = value
            if not source_fields:
                configured.pop(source, None)

        return configured

    def first_env_value(self, names: List[str]) -> Optional[str]:
        for name in names:
            value = os.environ.get(name, "").strip()
            if value:
                return value
        return None

    def render_api_keys_yaml(self, api_keys: Dict[str, Dict[str, str]]) -> str:
        lines = ["apikeys:"]
        for source in sorted(api_keys.keys(), key=str.lower):
            lines.append(f"  {source}:")
            fields = api_keys[source]
            for field_name in sorted(fields.keys()):
                escaped = fields[field_name].replace('"', '\\"')
                lines.append(f"    {field_name}: \"{escaped}\"")
        lines.append("")
        return "\n".join(lines)

    def api_key_target_paths(self, tool_path: str) -> List[Path]:
        path = Path(tool_path)
        if path.is_dir():
            candidates = [path / "api-keys.yaml"]
            data_path = path / "theHarvester" / "data" / "api-keys.yaml"
            if data_path.parent.is_dir():
                candidates.append(data_path)
            return candidates
        home_config = Path.home() / ".theHarvester" / "api-keys.yaml"
        return [home_config]

    def install_nmap(self) -> None:
        if shutil.which("nmap") and self.probe_tool("nmap", shutil.which("nmap"))[0]:
            return
        if is_debian_like():
            sudo_prefix = ["sudo"] if hasattr(os, "geteuid") and os.geteuid() != 0 and shutil.which("sudo") else []
            self.execute_command(sudo_prefix + ["apt-get", "update"], label="apt update", check=True, timeout=1800, show_spinner=True)
            self.execute_command(sudo_prefix + ["apt-get", "install", "-y", "nmap"], label="apt install nmap", check=True, timeout=1800, show_spinner=True)
            return
        if is_macos():
            brew = shutil.which("brew")
            if not brew:
                raise InstallError("nmap is required on macOS. Install Homebrew and run: brew install nmap")
            self.execute_command([brew, "install", "nmap"], label="brew install nmap", check=True, timeout=1800, show_spinner=True)
            return
        raise InstallError("nmap is required. Install it with your system package manager and rerun the pipeline.")

    def ensure_go_fallback_prerequisites(self) -> None:
        if shutil.which("go"):
            return
        if is_debian_like():
            sudo_prefix = ["sudo"] if hasattr(os, "geteuid") and os.geteuid() != 0 and shutil.which("sudo") else []
            self.execute_command(sudo_prefix + ["apt-get", "update"], label="apt update", check=True, timeout=1800, show_spinner=True)
            self.execute_command(sudo_prefix + ["apt-get", "install", "-y", *APT_FALLBACK_PACKAGES], label="apt install base packages", check=True, timeout=1800, show_spinner=True)
            return
        if is_macos():
            brew = shutil.which("brew")
            if not brew:
                raise InstallError("Go is required as a fallback tool installer on macOS. Install Homebrew and run: brew install go")
            self.execute_command([brew, "install", "go"], label="brew install go", check=True, timeout=1800, show_spinner=True)
            return
