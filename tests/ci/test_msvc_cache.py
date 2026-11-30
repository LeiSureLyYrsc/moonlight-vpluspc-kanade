import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts" / "ci"))
from audit_msvc_cache import LINKED_TARGETS, STATIC_TARGETS, audit, audit_makefile


COMPILE = """\
CC            = sccache.exe cl.exe
CXX           = sccache.exe cl.exe
CFLAGS        = -O2 /GL /Z7 /Fdrelease\\target.vc.pdb $(DEFINES)
CXXFLAGS      = -O2 /GL /Z7 /Fd"release\\target space.vc.pdb" $(DEFINES)
.cpp.obj:
\t$(CXX) -c $(CXXFLAGS) $(INCPATH) -Fo$@ $<
.c.obj:
\t$(CC) -c $(CFLAGS) $(INCPATH) -Fo$@ $<
"""
LINK = """\
LINKER        = link
LFLAGS        = /LTCG /OPT:REF /DEBUG
\t$(LINKER) $(LFLAGS) /OUT:$(DESTDIR_TARGET) @<<
<<
"""
LIB = "LIBAPP        = lib /NOLOGO\n"


class TestMsvcCacheAudit(unittest.TestCase):
    def test_qmake_fd_and_link_response_file_are_allowed(self):
        self.assertEqual(audit_makefile(COMPILE + LINK, linked=True), [])
        self.assertEqual(audit_makefile(COMPILE + LIB, linked=False), [])

    def test_rejects_flag_and_tool_regressions(self):
        for original, replacement, diagnostic in (
            ("/Z7", "-Zi", "conflicting"),
            ("/Z7", "/Z7 /ZI", "conflicting"),
            ("/GL", "", "/GL"),
            ("sccache.exe cl.exe", "cl", "sccache cl"),
            ("-Fo$@ $<", "-Fo$@ @<<", "batched"),
            (".cpp.obj:", "{src}.cpp{release}.obj::", "batched"),
            ("= link", "= sccache link", "link directly"),
            ("/LTCG", "", "/LTCG"),
            ("/DEBUG", "", "/DEBUG"),
        ):
            with self.subTest(replacement=replacement, original=original):
                broken = (COMPILE + LINK).replace(original, replacement, 1)
                self.assertIn(diagnostic, "\n".join(audit_makefile(broken, linked=True)))

    def test_directory_requires_all_release_makefiles(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual(len(audit(root)), len(LINKED_TARGETS) + len(STATIC_TARGETS))
            for target in (*LINKED_TARGETS, *STATIC_TARGETS):
                makefile = root / target / "Makefile.Release"
                makefile.parent.mkdir()
                makefile.write_text(COMPILE + (LINK if target in LINKED_TARGETS else LIB))
            self.assertEqual(audit(root), [])
