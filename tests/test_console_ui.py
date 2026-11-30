import io
import os
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys_path = str(ROOT / "src")
if sys_path not in sys.path:
    sys.path.insert(0, sys_path)

from recon_attack_surface_discovery import ui
from recon_attack_surface_discovery.services.input_service import InputService
from recon_attack_surface_discovery.shared import print_block


def capture(stdout=None):
    return redirect_stdout(stdout if stdout is not None else io.StringIO())


class ConsoleUiTestCase(unittest.TestCase):
    def setUp(self):
        self._env = os.environ.copy()
        ui.reset_palette()

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env)
        ui.reset_palette()

    def test_block_geometry_matches_standard(self):
        os.environ["NO_COLOR"] = "1"
        ui.reset_palette()
        out = io.StringIO()
        with capture(out):
            print_block("SAMPLE", [ui.Param("domain", "example.com"), "", "plain line"])
        rows = out.getvalue().splitlines()
        self.assertEqual(rows[0], "    ┌─[ SAMPLE ]")
        self.assertEqual(rows[1], "    │")
        self.assertEqual(rows[2], "    │  domain : example.com")
        self.assertEqual(rows[3], "    │")
        self.assertEqual(rows[4], "    │  plain line")
        self.assertEqual(rows[-3], "    │")
        self.assertEqual(rows[-2], "    └─")
        self.assertEqual(rows[-1], "")

    def test_params_align_to_name_value_format(self):
        os.environ["NO_COLOR"] = "1"
        ui.reset_palette()
        out = io.StringIO()
        with capture(out):
            print_block("ALIGNED", [ui.Param("ip", "203.0.113.9"), ui.Param("port-state-filter", "open")])
        rows = out.getvalue().splitlines()
        self.assertEqual(rows[2], "    │  ip                : 203.0.113.9")
        self.assertEqual(rows[3], "    │  port-state-filter : open")
        self.assertEqual(rows[2].index(" : "), rows[3].index(" : "))

    def test_plain_strings_with_name_colon_value_are_aligned(self):
        os.environ["NO_COLOR"] = "1"
        ui.reset_palette()
        out = io.StringIO()
        with capture(out):
            print_block("LEGACY", ["status : completed", "mode   : exact codes"])
        rows = out.getvalue().splitlines()
        self.assertEqual(rows[2].index(" : "), rows[3].index(" : "))
        self.assertIn("status", rows[2])
        self.assertIn("completed", rows[2])

    def test_color_support_matrix(self):
        stream = io.StringIO()
        cases = [
            ({"NO_COLOR": "1", "FORCE_COLOR": "1"}, False),
            ({"NO_COLOR": "1"}, False),
            ({"FORCE_COLOR": "1"}, True),
            ({"FORCE_COLOR": "0"}, False),
            ({}, False),  # StringIO is not a TTY
        ]
        for env, expected in cases:
            with self.subTest(env=env):
                os.environ.pop("NO_COLOR", None)
                os.environ.pop("FORCE_COLOR", None)
                os.environ.update(env)
                ui.reset_palette()
                self.assertEqual(ui.color_enabled(stream), expected)

    def test_palette_uses_specified_rgb_colors(self):
        os.environ["FORCE_COLOR"] = "1"
        ui.reset_palette()
        out = io.StringIO()
        with capture(out):
            print_block("COLORED", [ui.Section("Sources")])
        text = out.getvalue()
        self.assertIn("\x1b[38;2;34;184;207mCOLORED\x1b[0m", text)   # cyan title
        self.assertIn("\x1b[38;2;34;184;207mSources\x1b[0m", text)  # cyan section

    def test_success_and_error_status_values_are_colored(self):
        os.environ["FORCE_COLOR"] = "1"
        ui.reset_palette()
        out = io.StringIO()
        with capture(out):
            print_block("STATUSES", [ui.Param("status", "completed"), ui.Param("status", "failed"), ui.Param("status", "skipped")])
        text = out.getvalue()
        self.assertIn("\x1b[38;2;134;217;147mcompleted\x1b[0m", text)  # green
        self.assertIn("\x1b[38;2;237;100;100mfailed\x1b[0m", text)     # red
        self.assertIn("\x1b[38;2;228;188;114mskipped\x1b[0m", text)    # yellow warning

    def test_marks_are_colored(self):
        os.environ["FORCE_COLOR"] = "1"
        ui.reset_palette()
        out = io.StringIO()
        with capture(out):
            print_block("MARKS", ["✓ theharvester /path | 1.0", "✗ nmap missing", "• extra source"])
        text = out.getvalue()
        self.assertIn("\x1b[38;2;134;217;147m✓\x1b[0m", text)
        self.assertIn("\x1b[38;2;237;100;100m✗\x1b[0m", text)
        self.assertIn("\x1b[38;2;156;163;175m•\x1b[0m", text)

    def test_live_block_non_interactive_plain_output(self):
        os.environ["NO_COLOR"] = "1"
        ui.reset_palette()
        out = io.StringIO()
        with capture(out):
            block = ui.LiveBlock("LIVE", [ui.Param("targets", "3")])
            block.open()
            block.update("[####----] 2/4 done | ok 2 | err 0 | active 1")
            block.update("[########] 4/4 done | ok 4 | err 0 | active 0")
            block.close([ui.Param("processed", "4/4"), ui.Param("errors", "0")])
        text = out.getvalue()
        self.assertNotIn("\r", text)
        rows = text.splitlines()
        self.assertEqual(rows[0], "    ┌─[ LIVE ]")
        self.assertIn("targets : 3", rows[2])
        self.assertNotIn("4/4 done", text)  # transient progress is skipped
        self.assertEqual(rows[-3], "    │")
        self.assertEqual(rows[-2], "    └─")
        self.assertIn("processed : 4/4", text)

    def test_live_block_interactive_keeps_progress_and_geometry(self):
        os.environ["NO_COLOR"] = "1"
        ui.reset_palette()
        out = io.StringIO()
        with patch.object(ui, "interactive_output", return_value=True), capture(out):
            block = ui.LiveBlock("LIVE", [ui.Param("targets", "1")])
            block.open()
            block.update("[########] 1/1 done | ok 1 | err 0 | active 0")
            block.close([ui.Param("processed", "1/1")], keep_last_progress=True)
        text = out.getvalue()
        self.assertIn("\r", text)
        rows = text.splitlines()
        self.assertEqual(rows[0], "    ┌─[ LIVE ]")
        self.assertTrue(any("1/1 done" in row for row in rows))  # progress line kept
        self.assertEqual(rows[-2], "    └─")
        self.assertEqual(rows[-1], "")

    def test_progress_rows_are_padded_to_full_width(self):
        os.environ["NO_COLOR"] = "1"
        ui.reset_palette()
        out = io.StringIO()
        with patch.object(ui, "interactive_output", return_value=True), capture(out):
            block = ui.LiveBlock("PAD", [])
            block.open()
            block.update("[##------] 1/4")
            block.update("[#######-] 3/4")
            block.close([], keep_last_progress=False)
        writes = [part for part in out.getvalue().split("\r") if part.startswith("    │  [")]
        visible = [ui.visible_len(part) for part in writes]
        self.assertEqual(len(set(visible)), 1, f"rows must fully cover each other: {visible}")

    def test_prompt_line_puts_answer_on_next_line(self):
        os.environ["NO_COLOR"] = "1"
        ui.reset_palette()
        out = io.StringIO()
        with patch("builtins.input", return_value="2") as mocked, capture(out):
            answer = ui.prompt_line(ui.format_prompt("Select DNS profile", 1))
        self.assertEqual(answer, "2")
        mocked.assert_called_once_with("")
        self.assertTrue(out.getvalue().endswith("Select DNS profile (default: 1) > \n"))

    def test_prompt_without_default_has_no_hint(self):
        os.environ["NO_COLOR"] = "1"
        ui.reset_palette()
        self.assertEqual(ui.format_prompt("Add target domain"), "Add target domain > ")
        self.assertEqual(ui.format_prompt("Select ports", 1), "Select ports (default: 1) > ")

    def test_invalid_port_state_reprompts_near_request_without_block_repeat(self):
        os.environ["NO_COLOR"] = "1"
        ui.reset_palette()
        out = io.StringIO()
        with patch("builtins.input", side_effect=["9", "2"]), capture(out):
            selected = InputService().configure_port_states()
        self.assertEqual(selected, "filtered")
        text = out.getvalue()
        self.assertEqual(text.count("┌─[ PORT STATUS FILTER ]"), 1, "the block must not be repeated")
        first_prompt = text.index("Select exported port states (default: 1) > \n")
        error_line = text.index("Invalid choice: 9.")
        second_prompt = text.index("Select exported port states (default: 1) > \n", first_prompt + 1)
        self.assertLess(first_prompt, error_line)
        self.assertLess(error_line, second_prompt)

    def test_spinner_is_quiet_without_control_characters_off_tty(self):
        os.environ["NO_COLOR"] = "1"
        ui.reset_palette()
        out = io.StringIO()
        with capture(out):
            with ui.Spinner("git clone theHarvester"):
                pass
        text = out.getvalue()
        self.assertNotIn("\r", text)
        self.assertIn("Run : git clone theHarvester", text)

    def test_spinner_cleans_line_on_tty_exit(self):
        os.environ["NO_COLOR"] = "1"
        ui.reset_palette()
        out = io.StringIO()
        with patch.object(ui, "interactive_output", return_value=True), capture(out):
            with ui.Spinner("git clone theHarvester"):
                pass
        text = out.getvalue()
        self.assertIn("\r", text)
        segments = text.split("\r")
        self.assertIn("Run :", segments[-3])
        self.assertNotEqual(segments[-2], "")
        self.assertTrue(set(segments[-2]) == {" "}, "spinner must erase its row with spaces")
        self.assertEqual(segments[-1], "")

    def test_fit_console_line_trims_and_pads(self):
        long_line = "x" * 400
        fitted = ui.fit_console_line(long_line, columns=100)
        self.assertEqual(len(fitted), 99)
        self.assertTrue(fitted.endswith("..."))
        short = ui.fit_console_line("abc", columns=100)
        self.assertEqual(len(short), 99)
        self.assertEqual(short.rstrip(), "abc")

    def test_fit_visible_keeps_ansi_sequences_intact(self):
        os.environ["FORCE_COLOR"] = "1"
        ui.reset_palette()
        painted = ui.paint("y" * 200, "title")
        fitted = ui.fit_visible(painted, columns=60)
        self.assertEqual(ui.ANSI_RE.sub("", fitted), "y" * 56 + "...")


if __name__ == "__main__":
    unittest.main()
