import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = (ROOT / ".github/workflows/kanade-validation.yml").read_text(encoding="utf-8")
POLICY = "github.event_name == 'push' || inputs.compiler_cache"


class TestCacheWorkflow(unittest.TestCase):
    def test_event_policy(self):
        # Pin the two terms and dispatch default that the event table exercises.
        self.assertRegex(WORKFLOW, r"(?m)^  push:\n    branches: \[master\]$")
        default = re.search(r"(?m)^      compiler_cache:\n[^\n]+\n"
                            r"        type: boolean\n        default: (true|false)$", WORKFLOW)
        self.assertIsNotNone(default)
        self.assertIn(f"if: {POLICY}\n", WORKFLOW)
        for event, supplied, expected in (
            ("push", None, True),
            ("workflow_dispatch", None, True),
            ("workflow_dispatch", True, True),
            ("workflow_dispatch", False, False),
        ):
            with self.subTest(event=event, supplied=supplied):
                dispatch_input = supplied
                if event == "workflow_dispatch" and supplied is None:
                    dispatch_input = default[1] == "true"
                self.assertEqual(event == "push" or bool(dispatch_input), expected)

    def test_same_policy_controls_every_cache_path(self):
        for step in (
            "Install and verify the compiler cache",
            "Restore compiler objects (never build outputs)",
            "Audit generated compiler commands and capture cache statistics",
        ):
            with self.subTest(step=step):
                self.assertIn(f"- name: {step}\n        if: {POLICY}\n", WORKFLOW)
        self.assertIn(f"({POLICY}) && 'jom + sccache' || 'jom'", WORKFLOW)
        self.assertEqual(WORKFLOW.count(f"MOONLIGHT_SCCACHE: ${{{{ ({POLICY}) && '1' || '0' }}}}"), 2)
        self.assertIn("compiler_cache_experiment = $env:MOONLIGHT_SCCACHE -eq '1'", WORKFLOW)
        self.assertIn("MOONLIGHT_KANADE_PORTABLE_JOM: '1'", WORKFLOW)
        build_script = (ROOT / "scripts/build-arch.bat").read_text(encoding="utf-8")
        self.assertIn('set JOM_CMD="%~dp0jom.exe" -j2', build_script)

    def test_save_requires_master_and_no_exact_hit_after_upload(self):
        self.assertIn(f"if: ({POLICY}) && github.ref == 'refs/heads/master' && "
                      "steps.restore-compiler-cache.outputs.cache-hit != 'true'", WORKFLOW)
        self.assertLess(WORKFLOW.index("- name: Record portable provenance"),
                        WORKFLOW.index("uses: actions/upload-artifact@v4"))
        self.assertLess(WORKFLOW.index("uses: actions/upload-artifact@v4"),
                        WORKFLOW.index("uses: actions/cache/save@v4"))
