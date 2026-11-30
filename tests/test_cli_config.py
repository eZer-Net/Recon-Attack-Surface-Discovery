import unittest
from unittest.mock import patch

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from recon_attack_surface_discovery.services.orchestrator_service import PipelineOrchestratorService
from recon_attack_surface_discovery.shared import DEFAULT_PORTS, InputValidationError, RunConfig


class CliConfigTests(unittest.TestCase):
    def setUp(self):
        self.orchestrator = PipelineOrchestratorService()

    def test_defaults_are_non_interactive_safe_profile(self):
        args = self.orchestrator.parse_cli_args(["example.com", "--defaults"])
        config = self.orchestrator.run_config_from_cli(args)
        self.assertEqual(config.dns_bruteforce_profile, "disabled")
        self.assertIsNone(config.status_codes)
        self.assertFalse(config.full_scan)
        self.assertEqual(config.ports, DEFAULT_PORTS)

    def test_open_default_matches_all_interactive_baseline_choices(self):
        expected = self.orchestrator.run_config_from_cli(
            self.orchestrator.parse_cli_args(["example.com", "--defaults"])
        )
        self.assertEqual(expected.port_states, "open")
        self.assertEqual(RunConfig(ports=DEFAULT_PORTS).port_states, "open")
        with self.subTest(choice=""), patch("builtins.input", side_effect=[""] * 8):
            self.assertEqual(self.orchestrator.input_service.configure_pipeline(), expected)
        # The six choice menus accept "1"; the two free-form depth prompts
        # take the defaults on Enter.
        with self.subTest(choice="1"), patch("builtins.input", side_effect=["1", "1", "1", "1", "1", "1", "", ""]):
            self.assertEqual(self.orchestrator.input_service.configure_pipeline(), expected)

    def test_port_state_default_and_overrides_in_automation(self):
        for flags in (["--dns", "small"], ["--ports", "80,443"], ["--ports", "full"], ["--full-scan"]):
            for state in (None, "open", "filtered", "open-filtered", "all"):
                with self.subTest(flags=flags, state=state):
                    argv = ["example.com", *flags]
                    if state is not None:
                        argv.extend(["--port-states", state])
                    config = self.orchestrator.run_config_from_cli(self.orchestrator.parse_cli_args(argv))
                    self.assertEqual(config.port_states, state or "open")

    def test_interactive_port_state_overrides(self):
        for choice, expected in (("2", "filtered"), ("3", "open-filtered"), ("4", "all")):
            with self.subTest(choice=choice), patch("builtins.input", return_value=choice):
                self.assertEqual(self.orchestrator.input_service.configure_port_states(), expected)

    def test_cli_accepts_status_classes_and_custom_ports(self):
        args = self.orchestrator.parse_cli_args([
            "example.com", "--dns", "small", "--http-status", "2xx,3xx", "--ports", "80,443,8080"
        ])
        config = self.orchestrator.run_config_from_cli(args)
        self.assertEqual(config.dns_bruteforce_profile, "small")
        self.assertIn(200, config.status_codes)
        self.assertIn(399, config.status_codes)
        self.assertNotIn(404, config.status_codes)
        self.assertEqual(config.ports, [80, 443, 8080])

    def test_partial_automation_flag_keeps_baseline_for_unspecified_settings(self):
        args = self.orchestrator.parse_cli_args(["example.com", "--dns", "small"])
        self.assertTrue(self.orchestrator.cli_config_requested(args))
        config = self.orchestrator.run_config_from_cli(args)
        self.assertEqual(config.dns_bruteforce_profile, "small")
        self.assertIsNone(config.status_codes)
        self.assertFalse(config.full_scan)
        self.assertEqual(config.ports, DEFAULT_PORTS)

    def test_full_scan_flag_overrides_port_profile(self):
        args = self.orchestrator.parse_cli_args(["example.com", "--defaults", "--full-scan"])
        config = self.orchestrator.run_config_from_cli(args)
        self.assertTrue(config.full_scan)
        self.assertEqual(config.ports, [])

    def test_port_state_flag_for_selected_and_full_profiles(self):
        for flags in (["--ports", "80,443"], ["--ports", "full"], ["--full-scan"]):
            args = self.orchestrator.parse_cli_args(["example.com", *flags, "--port-states", "open-filtered"])
            self.assertTrue(self.orchestrator.cli_config_requested(args))
            self.assertEqual(self.orchestrator.run_config_from_cli(args).port_states, "open-filtered")

    def test_custom_dns_requires_wordlist(self):
        args = self.orchestrator.parse_cli_args(["example.com", "--dns", "custom"])
        with self.assertRaises(InputValidationError):
            self.orchestrator.run_config_from_cli(args)


if __name__ == "__main__":
    unittest.main()
