"""Tests for the window's design system and custom widgets.

The pure colour/animation tests run everywhere. The widget and layout tests
open a real Tk window and skip themselves where Tk cannot open one.
"""

import os
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from desktop import theme  # noqa: E402


class ThemeMathTests(unittest.TestCase):
    def test_blend_and_endpoints(self):
        self.assertEqual(theme.blend("#000000", "#ffffff", 0.0), "#000000")
        self.assertEqual(theme.blend("#000000", "#ffffff", 1.0), "#ffffff")
        self.assertEqual(theme.blend("#000000", "#ffffff", 0.5), "#808080")
        self.assertEqual(theme.blend("#123456", "#654321", 0.0), "#123456")

    def test_easing_curves_start_and_end_exactly(self):
        for curve in (theme.ease_out_cubic, theme.ease_in_out_cubic, theme.ease_out_quint):
            self.assertEqual(curve(0.0), 0.0)
            self.assertEqual(curve(1.0), 1.0)
            self.assertGreaterEqual(curve(0.25), 0.0)
            self.assertLessEqual(curve(0.25), 1.0)
            self.assertGreater(curve(0.75), curve(0.25))
        for curve in (theme.ease_out_cubic, theme.ease_out_quint):
            self.assertGreater(curve(0.5), 0.5)
        self.assertAlmostEqual(theme.ease_in_out_cubic(0.5), 0.5, places=6)
        self.assertEqual(theme.ease_out_cubic(1.2), 1.0)
        self.assertEqual(theme.ease_out_cubic(-0.3), 0.0)

    def test_palettes_have_the_same_keys(self):
        def keys(value):
            if isinstance(value, dict):
                return {key: keys(item) for key, item in value.items()}
            return None

        self.assertEqual(keys(theme.LIGHT), keys(theme.DARK))
        self.assertEqual(set(theme.LIGHT["severities"]), set(theme.DARK["severities"]))
        self.assertEqual(set(theme.LIGHT["grades"]), set(theme.DARK["grades"]))

    def test_every_text_colour_reads_clearly(self):
        for name, palette in theme.PALETTES.items():
            surface = palette["surface"]
            for key in ("fg", "fg_muted", "accent", "attack_text", "success", "warning"):
                self.assertGreaterEqual(
                    theme.contrast(palette[key], surface), 4.5,
                    "%s %s on surface" % (name, key),
                )
            for severity, colour in palette["severities"].items():
                self.assertGreaterEqual(
                    theme.contrast(colour, surface), 4.5, "%s %s" % (name, severity)
                )
                self.assertGreaterEqual(
                    theme.contrast(colour, palette["surface_alt"]), 4.5,
                    "%s %s zebra" % (name, severity),
                )
            for accent_key in ("accent", "attack"):
                fill = theme.button_fill(palette[accent_key])
                self.assertGreaterEqual(
                    theme.contrast(fill, "#ffffff"), 4.5,
                    "%s %s button fill" % (name, accent_key),
                )

    def test_blend_palette_is_recursive(self):
        mixed = theme.blend_palette(theme.LIGHT, theme.DARK, 0.5)
        self.assertEqual(mixed["bg"], theme.blend(theme.LIGHT["bg"], theme.DARK["bg"], 0.5))
        self.assertEqual(
            mixed["severities"]["HIGH"],
            theme.blend(theme.LIGHT["severities"]["HIGH"], theme.DARK["severities"]["HIGH"], 0.5),
        )
        self.assertEqual(theme.blend_palette(theme.LIGHT, theme.DARK, 0.0)["bg"], theme.LIGHT["bg"])
        self.assertEqual(theme.blend_palette(theme.LIGHT, theme.DARK, 1.0)["bg"], theme.DARK["bg"])

    def test_resolve_theme(self):
        self.assertEqual(theme.resolve_theme("light", "dark"), "light")
        self.assertEqual(theme.resolve_theme("dark", "light"), "dark")
        self.assertEqual(theme.resolve_theme("system", "dark"), "dark")
        self.assertEqual(theme.resolve_theme("system", "light"), "light")

    def test_preference_round_trip(self):
        folder = tempfile.mkdtemp(prefix="gensql-ui-")
        path = os.path.join(folder, "nested", "ui.json")
        self.assertEqual(theme.load_preference(path), "system")
        self.assertTrue(theme.save_preference("dark", path))
        self.assertEqual(theme.load_preference(path), "dark")
        self.assertFalse(theme.save_preference("neon", path))
        self.assertEqual(theme.load_preference(path), "dark")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("not json")
        self.assertEqual(theme.load_preference(path), "system")


try:
    import tkinter  # noqa: F401

    _HAS_TK = True
except Exception:  # noqa: BLE001 - a headless machine still runs the colour tests
    _HAS_TK = False


@unittest.skipUnless(_HAS_TK, "tkinter is not installed here")
class WindowDesignTests(unittest.TestCase):
    """One window for the whole class; each test resets what it touches."""

    @classmethod
    def setUpClass(cls):
        cls._saver = mock.patch("desktop.theme.save_preference", return_value=True)
        cls._saver.start()
        try:
            from desktop.app import App

            cls.app = App()
            cls.app.withdraw()
            cls.app.update()
        except Exception as error:  # noqa: BLE001 - headless CI
            cls._saver.stop()
            raise unittest.SkipTest("Tk cannot open a window here: %s" % error)

    @classmethod
    def tearDownClass(cls):
        try:
            cls.app.destroy()
        except Exception:  # noqa: BLE001 - already gone
            pass
        cls._saver.stop()

    def setUp(self):
        app = self.app
        app.set_theme_preference("light", animate=False)
        app.show_section("defense", animate=False)
        app.mode.set("quick")
        app._on_mode_change()
        app.attack_goal.set("quick")
        app._on_attack_goal_change()
        app.online.set(False)
        app.authorised.set(False)
        app.target_url.set("")
        app.chip_parameter.set("\u2014")
        app.chip_injection.set("\u2014")
        app.chip_dbms.set("\u2014")
        app.chip_requests.set("0")
        app.attack_status.set("Ready.")
        app.update()

    def pump(self, seconds=0.6):
        deadline = time.time() + seconds
        while time.time() < deadline:
            self.app.update()
            time.sleep(0.01)
        self.app.update()

    def test_theme_switch_repaints_every_surface(self):
        app = self.app
        app.show_section("defense", animate=False)
        app.set_theme_preference("dark")
        self.pump(0.8)
        self.assertEqual(app.theme_preference, "dark")
        self.assertEqual(app.palette["bg"], theme.DARK["bg"])
        self.assertEqual(app.cget("bg"), theme.DARK["bg"])
        self.assertEqual(app.defense_config_card.body.cget("bg"), theme.DARK["surface"])
        self.assertEqual(app.console.cget("bg"), theme.DARK["log_bg"])
        self.assertEqual(str(app.tree.tag_configure("even", "background")).lower(),
                         theme.DARK["surface_alt"].lower())
        self.assertNotIn("theme", app._anim_jobs)
        self.assertIn("Dark", app.theme_button.cget("text"))

        app.set_theme_preference("light")
        self.pump(0.8)
        self.assertEqual(app.cget("bg"), theme.LIGHT["bg"])
        self.assertEqual(str(app.tree.tag_configure("odd", "background")).lower(),
                         theme.LIGHT["surface"].lower())
        self.assertIn("Light", app.theme_button.cget("text"))

    def test_tabs_slide_and_accent_follows(self):
        app = self.app
        app.show_section("attack")
        deadline = time.time() + 3
        while time.time() < deadline and app.accent != app.accents["attack"]:
            app.update()
            time.sleep(0.01)
        self.pump(0.45)
        self.assertEqual(app.accent, app.accents["attack"])
        self.assertEqual(app.brand.cget("fg"), app.accents["attack"])
        self.assertEqual(app.tabs.active, "attack")
        self.assertAlmostEqual(app.tabs._pill_x, app.tabs._slot_x(1), delta=0.6)
        self.assertEqual(str(app._style.lookup("Run.TButton", "background")),
                         app.accents["attack"])

        app.show_section("defense")
        self.pump(0.45)
        self.assertEqual(app.accent, app.accents["defense"])
        self.assertAlmostEqual(app.tabs._pill_x, app.tabs._slot_x(0), delta=0.6)

    def test_nav_click_updates_mode_and_pill(self):
        app = self.app
        row = app.mode_nav.rows["audit"]
        app.mode_nav._on_click(mock.Mock(y=row["y"] + 4))
        self.pump(0.5)
        self.assertEqual(app.mode.get(), "audit")
        self.assertEqual(app.mode_nav.selected, "audit")
        self.assertAlmostEqual(app.mode_nav._pill_y, row["y"], delta=0.6)
        self.assertEqual(app.target_label.cget("text"), "Project folder")

    def test_mode_switch_updates_the_entry_variable(self):
        app = self.app
        app.mode.set("web")
        app._on_mode_change()
        app.update()
        app.url.set("https://example.test")
        self.assertEqual(app.target_entry.entry.get(), "https://example.test")
        self.assertTrue(app.browse_button.instate(["disabled"]))
        self.assertTrue(app.online_check.instate(["disabled"]))
        app.mode.set("audit")
        app._on_mode_change()
        app.path.set("/tmp/example")
        self.assertEqual(app.target_entry.entry.get(), "/tmp/example")
        self.assertTrue(app.browse_button.instate(["!disabled"]))

    def test_pill_button_hover_press_and_disabled(self):
        app = self.app
        calls = []
        original = app.run_button._command
        app.run_button._command = lambda: calls.append(1)
        try:
            app.run_button._on_enter()
            self.pump(0.25)
            self.assertGreater(app.run_button._hover, 0.9)
            app.run_button._on_press()
            app.run_button._on_release(mock.Mock(x=4, y=4))
            self.assertEqual(len(calls), 1)
            app.run_button.state(["disabled"])
            self.assertTrue(app.run_button.instate(["disabled"]))
            self.assertFalse(app.run_button.instate(["!disabled"]))
            app.run_button.invoke()
            self.assertEqual(len(calls), 1)
            app.run_button.state(["!disabled"])
            self.assertTrue(app.run_button.instate(["!disabled"]))
        finally:
            app.run_button._command = original
            app.run_button.state(["!disabled"])
            app.run_button._on_leave()
            app.run_button._hover = 0.0
            app.run_button._redraw()

    def test_button_text_reconfigure_resizes(self):
        app = self.app
        before = app.theme_button.winfo_reqwidth()
        app.theme_button.configure(text="\u263e  A much longer label")
        app.update()
        after = app.theme_button.winfo_reqwidth()
        self.assertGreater(after, before)
        app._update_theme_button()
        app.update()

    def test_toggle_animates_and_ignores_clicks_when_disabled(self):
        app = self.app
        app.online.set(False)
        self.pump(0.3)
        self.assertEqual(round(app.online_check._pos, 2), 0.0)
        app.online_check.state(["disabled"])
        app.online_check._toggle()
        self.assertFalse(app.online.get())
        app.online_check.state(["!disabled"])
        app.online_check._toggle()
        self.pump(0.35)
        self.assertTrue(app.online.get())
        self.assertEqual(round(app.online_check._pos, 2), 1.0)
        app.online.set(False)
        self.pump(0.3)

    def test_entry_focus_ring_animates(self):
        app = self.app
        app.target_entry._on_focus_out()
        self.pump(0.2)
        idle_items = len(app.target_entry.find_withtag("border"))
        app.target_entry._on_focus_in()
        self.pump(0.25)
        self.assertTrue(app.target_entry._focused)
        self.assertGreater(len(app.target_entry.find_withtag("border")), idle_items)
        app.target_entry._on_focus_out()
        self.pump(0.2)

    def test_chip_elides_and_flashes(self):
        app = self.app
        chip = app._chips[1]
        app.chip_parameter.set("a_parameter_name_that_is_far_too_long_to_fit")
        self.assertGreater(chip._flash, 0.0)
        self.assertIn("\u2026", chip._value)
        self.pump(0.4)
        self.assertLess(chip._flash, 0.05)
        app.chip_parameter.set("id")
        self.pump(0.4)
        self.assertEqual(chip._value, "id")

    def test_grade_badge_reveals_and_clears(self):
        app = self.app
        app.grade_label.configure(text="A+")
        self.pump(0.55)
        self.assertEqual(app.grade_label.grade, "A+")
        self.assertEqual(round(app.grade_label._progress, 2), 1.0)
        self.assertIn("A+", [app.grade_label.itemcget(item, "text")
                             for item in app.grade_label.find_all()
                             if app.grade_label.type(item) == "text"])
        app.grade_label.configure(text="")
        self.assertEqual(app.grade_label.cget("text"), "")

    def test_progress_shimmer_and_toast(self):
        app = self.app
        app.progress.start()
        self.pump(0.2)
        self.assertTrue(app.progress._running)
        self.assertIn("shimmer", app.progress._anim_jobs)
        app.progress.stop()
        self.assertFalse(app.progress._running)
        self.assertNotIn("shimmer", app.progress._anim_jobs)
        app.toast.show("Saved", "success")
        self.pump(0.3)
        self.assertTrue(app.toast._visible)
        self.assertTrue(app.toast.place_info())
        app.toast.hide()
        self.pump(0.45)
        self.assertFalse(app.toast._visible)
        self.assertFalse(app.toast.place_info())

    def test_attack_empty_state_clears_when_results_fill(self):
        app = self.app
        from desktop import attack

        app.show_section("attack")
        app.clear_attack()
        app.update()
        self.assertTrue(app.attack_empty_frame.place_info())
        summary = attack.summarise(["Parameter: id (GET)", "    Type: boolean-based blind",
                                    "back-end DBMS: MySQL >= 5.6"])
        result = attack.AttackResult(lines=["Parameter: id (GET)"],
                                     summary=dict(summary, verdict="SQL injection found."),
                                     exit_code=0)
        app._attack_done(result)
        app.update()
        self.assertTrue(app.attack_tree.get_children())
        self.assertFalse(app.attack_empty_frame.place_info())
        self.assertEqual(app.chip_parameter.get(), "id")

    def test_defense_report_fills_the_results_panel(self):
        app = self.app
        from defense import scoring
        from defense.models import Finding, Report

        finding = Finding(rule="CODE-EVAL-PY", title="eval on input", severity="HIGH",
                          detail="User input reaches eval.", fix="Use ast.literal_eval.",
                          file="app.py", line=4)
        report = Report(title="test", findings=[finding])
        result = __import__("desktop.controller", fromlist=["ScanResult"]).ScanResult(
            report=report, summary=scoring.summarise([finding]), written=[], exit_code=1,
        )
        app.show_section("defense")
        app._done(result)
        app.update()
        self.assertTrue(app.tree.get_children())
        self.assertEqual(app.grade_label.grade, scoring.summarise([finding])["grade"])
        self.assertIn("Score", app.summary_label.cget("text"))
        self.assertIn("critical", app.summary_label.cget("text"))
        self.assertFalse(app.defense_empty_frame.place_info())
        self.assertTrue(app.detail.get("1.0", "end").strip())
        self.assertTrue(app.save_button.instate(["!disabled"]))
        app.tree.delete(*app.tree.get_children())
        app._show_defense_empty("No findings yet", "Choose a mode and press Run.")
        app.update()
        self.assertTrue(app.defense_empty_frame.place_info())
        app.result = None

    def test_minimum_size_keeps_panes_usable(self):
        app = self.app
        if tkinter.TkVersion < 8.6:
            self.skipTest("Apple Tk 8.5 hangs when a window is shown on macOS 14 and later")
        app.deiconify()
        try:
            app.geometry("1180x760")
            self.pump(0.4)
            app.show_section("defense", animate=False)
            self.pump(0.2)
            panes = [app.defense_panes.nametowidget(pane) if isinstance(pane, str) else pane
                     for pane in app.defense_panes.panes()]
            self.assertGreaterEqual(panes[0].winfo_height(), 150)
            self.assertGreaterEqual(panes[1].winfo_height(), 80)
            self.assertGreaterEqual(app.tree.winfo_height(), 80)

            app.show_section("attack", animate=False)
            for goal, minimum, tree_minimum in (("quick", 100, 40), ("table", 70, 24),
                                                ("own", 70, 24)):
                app.attack_goal.set(goal)
                app._on_attack_goal_change()
                self.pump(0.25)
                panes = [app.attack_panes.nametowidget(pane) if isinstance(pane, str) else pane
                         for pane in app.attack_panes.panes()]
                self.assertGreaterEqual(panes[0].winfo_height(), 70, goal)
                self.assertGreaterEqual(panes[1].winfo_height(), minimum, goal)
                self.assertGreaterEqual(app.attack_tree.winfo_height(), tree_minimum, goal)
            app.attack_goal.set("quick")
            app._on_attack_goal_change()
        finally:
            app.withdraw()
            app.geometry("1320x880")
            self.pump(0.2)

    def test_exported_constants_still_exist(self):
        from desktop import app as app_module

        self.assertEqual(app_module.APP_NAME, "GenSQL Defense")
        self.assertTrue(str(app_module.VERSION))
        self.assertIn("HIGH", app_module.COLORS)
        self.assertIn("A+", app_module.GRADE_COLORS)
        self.assertEqual(set(app_module.PALETTES), {"light", "dark"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
