"""Read-only audit of Kanade's qmake-generated release makefiles (no build)."""

import argparse
from pathlib import Path
import re


LINKED_TARGETS = ("app", "AntiHooking", "clipboard-helper")
STATIC_TARGETS = ("h264bitstream", "moonlight-common-c", "qmdnsengine")
ASSIGNMENT = re.compile(r"^(\w+)[ \t]*=[ \t]*(.*)$", re.MULTILINE)
COMPILE = re.compile(r"^\t\$\((CC|CXX)\)\s+(.+)$", re.MULTILINE)


def audit_makefile(text: str, linked: bool) -> list[str]:
    errors = []
    assignments = {name: value.strip() for name, value in ASSIGNMENT.findall(text)}
    for tool in ("CC", "CXX"):
        if not re.fullmatch(r"sccache(?:\.exe)?\s+cl(?:\.exe)?", assignments.get(tool, ""), re.I):
            errors.append(f"{tool} must invoke sccache cl")
    for name in ("CFLAGS", "CXXFLAGS"):
        flags = assignments.get(name, "").split()
        if not {"Z7", "GL"}.issubset(f[1:] for f in flags if f.startswith(("-", "/"))):
            errors.append(f"{name} must retain /GL and use /Z7")
        if any(f in flags for f in ("/Zi", "-Zi", "/ZI", "-ZI", "/GL-", "-GL-")):
            errors.append(f"{name} has conflicting debug/LTCG flags")

    # Qt's non-batch inference rule uses one $<, and explicit object rules
    # name the source directly. Linker/librarian inline response files are OK.
    recipes = COMPILE.findall(text)
    if {tool for tool, _ in recipes} != {"CC", "CXX"}:
        errors.append("missing non-batch C or C++ compile recipes")
    if re.search(r"^\{.*\}\.obj::\s*$", text, re.MULTILINE | re.I) or any(
        "@<<" in command for _, command in recipes
    ):
        errors.append("batched compiler recipe found")

    if linked:
        if not re.fullmatch(r"link(?:\.exe)?", assignments.get("LINKER", ""), re.I):
            errors.append("LINKER must invoke link directly")
        flags = set(assignments.get("LFLAGS", "").upper().split())
        if not {"/DEBUG", "/LTCG"} <= flags or flags & {"/DEBUG:NONE", "/LTCG:OFF"}:
            errors.append("LFLAGS must retain /DEBUG and /LTCG")
        if not re.search(r"\$\(LINKER\)\s+\$\(LFLAGS\)", text):
            errors.append("missing linker recipe using LFLAGS")
    elif not re.fullmatch(r"lib(?:\.exe)?(?:\s+/NOLOGO)?", assignments.get("LIBAPP", ""), re.I):
        errors.append("LIBAPP must invoke lib directly")
    return errors


def audit(build_dir: Path) -> list[str]:
    errors = []
    for target in (*LINKED_TARGETS, *STATIC_TARGETS):
        path = build_dir / target / "Makefile.Release"
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"{path}: {exc}")
            continue
        errors.extend(f"{path}: {error}" for error in audit_makefile(text, target in LINKED_TARGETS))
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir", type=Path, help="e.g. build/build-x64-release")
    args = parser.parse_args()
    errors = audit(args.build_dir)
    if errors:
        parser.exit(1, "\n".join(errors) + "\n")
    print("Kanade MSVC sccache release makefile audit passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
