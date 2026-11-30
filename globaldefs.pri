# Support debug and release builds from command line for CI
CONFIG += debug_and_release

# Ensure symbols are always generated
CONFIG += force_debug_info

# Disable asserts on release builds
CONFIG(release, debug|release) {
    DEFINES += NDEBUG
}

# Enable CFG, EHCont, and CET
*-msvc {
    QMAKE_CFLAGS += -guard:cf -guard:ehcont
    QMAKE_CXXFLAGS += -guard:cf -guard:ehcont
    QMAKE_LFLAGS += -guard:cf -guard:ehcont

    contains(QT_ARCH, x86_64) {
        QMAKE_LFLAGS += -cetcompat
    }
}

# Enable ASan for Linux or macOS
#CONFIG += sanitizer sanitize_address

# Enable ASan for Windows
#QMAKE_CFLAGS += -fsanitize=address
#QMAKE_CXXFLAGS += -fsanitize=address
#QMAKE_LFLAGS += -incremental:no

# Propagate environment variable flags
QMAKE_CFLAGS   += $$(CFLAGS)
QMAKE_CXXFLAGS += $$(CXXFLAGS)
QMAKE_LFLAGS   += $$(LDFLAGS)

# Unsigned Kanade x64 packaging experiment; leave all other builds untouched.
win32-msvc:build_pass:CONFIG(release, debug|release):contains(QT_ARCH, x86_64) {
    moonlight_sccache = $$(MOONLIGHT_SCCACHE)
    moonlight_portable_jom = $$(MOONLIGHT_KANADE_PORTABLE_JOM)
    moonlight_sign = $$(SIGN)
    equals(moonlight_sccache, 1):equals(moonlight_portable_jom, 1):isEmpty(moonlight_sign) {
        CONFIG += no_batch
        QMAKE_CC = sccache.exe cl.exe
        QMAKE_CXX = sccache.exe cl.exe

        # default_post.prf copies these into the release flags after this file.
        QMAKE_CFLAGS_RELEASE_WITH_DEBUGINFO -= -Zi /Zi -ZI /ZI
        QMAKE_CXXFLAGS_RELEASE_WITH_DEBUGINFO -= -Zi /Zi -ZI /ZI
        QMAKE_CFLAGS -= -Zi /Zi -ZI /ZI
        QMAKE_CXXFLAGS -= -Zi /Zi -ZI /ZI
        QMAKE_CFLAGS_RELEASE_WITH_DEBUGINFO += /Z7
        QMAKE_CXXFLAGS_RELEASE_WITH_DEBUGINFO += /Z7
        # Keep force_debug_info and the unwrapped linker: /DEBUG still produces
        # its PDB. qmake may append compiler /Fd, which does not imply /Zi.
    }
}
