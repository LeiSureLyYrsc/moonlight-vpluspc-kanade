!win32-msvc*: error("Kanade transport requires MSVC Windows x64")
KANADE_TRANSPORT_DIR = $$(KANADE_TRANSPORT_DIR)
KANADE_TRANSPORT_REVISION = $$(KANADE_TRANSPORT_REVISION)
isEmpty(KANADE_TRANSPORT_DIR): error("Set KANADE_TRANSPORT_DIR or explicitly set CONFIG+=kanade_transport_disabled")
KANADE_TRANSPORT_DIR = $$clean_path("$$KANADE_TRANSPORT_DIR")
!contains(KANADE_TRANSPORT_REVISION, "^[0-9a-f]{40}$"): error("KANADE_TRANSPORT_REVISION must be a lowercase 40-hex upstream commit")
!exists("$$KANADE_TRANSPORT_DIR/kanade_transport.h"): error("Missing kanade_transport.h in KANADE_TRANSPORT_DIR")
!exists("$$KANADE_TRANSPORT_DIR/kanade_transport.lib"): error("Missing kanade_transport.lib in KANADE_TRANSPORT_DIR")
INCLUDEPATH += "$$KANADE_TRANSPORT_DIR"
LIBS += "$$KANADE_TRANSPORT_DIR/kanade_transport.lib"
DEFINES += KANADE_EMBEDDED_TRANSPORT KANADE_TRANSPORT_REVISION=$$KANADE_TRANSPORT_REVISION
