# Clean4399Launcher & SafeLaunchGuard - MinGW-w64 32-bit Native Windows Build Makefile
# Strictly NO UPX packing or obfuscation to guarantee AV cleanliness and transparency.

CXX          := i686-w64-mingw32-g++
WINDRES      := i686-w64-mingw32-windres
PYTHON       := python3
APP_VERSION  ?= 3.3.49.0

LAUNCHER_TARGET := Clean4399Launcher.exe
GUARD_TARGET    := SafeLaunchGuard.exe
TARGETS         := $(LAUNCHER_TARGET) $(GUARD_TARGET)

OBJ_DIR          := obj
LAUNCHER_OBJ_DIR := $(OBJ_DIR)/launcher
GUARD_OBJ_DIR    := $(OBJ_DIR)/guard

SRC_DIR          := src
GUARD_DIR        := guard
AUDIT_SCRIPT     := tools/verify_clean_pe.py

LAUNCHER_SRCS := \
	$(SRC_DIR)/main.cpp \
	$(SRC_DIR)/config.cpp \
	$(SRC_DIR)/credential_store.cpp \
	$(SRC_DIR)/game_resolver.cpp \
	$(SRC_DIR)/browser_host.cpp \
	$(SRC_DIR)/game_window.cpp \
	$(SRC_DIR)/game_tools.cpp \
	$(SRC_DIR)/launcher_ui.cpp \
	$(SRC_DIR)/flash_isolator.cpp \
	$(SRC_DIR)/time_scale.cpp
LAUNCHER_OBJS := $(patsubst $(SRC_DIR)/%.cpp,$(LAUNCHER_OBJ_DIR)/%.o,$(LAUNCHER_SRCS))
LAUNCHER_RC   := $(SRC_DIR)/app.rc
LAUNCHER_RES  := $(LAUNCHER_OBJ_DIR)/app.res.o

GUARD_SRCS := \
	$(GUARD_DIR)/guard_main.cpp \
	$(GUARD_DIR)/job_sandbox.cpp \
	$(GUARD_DIR)/session_cleaner.cpp \
	$(GUARD_DIR)/cold_storage.cpp
GUARD_OBJS := $(patsubst $(GUARD_DIR)/%.cpp,$(GUARD_OBJ_DIR)/%.o,$(GUARD_SRCS))
GUARD_RC   := $(GUARD_DIR)/guard.rc
GUARD_RES  := $(GUARD_OBJ_DIR)/guard.res.o

COMMON_CXXFLAGS   := -std=c++17 -O2 -march=pentium4 -msse2 -mfpmath=sse \
                     -flto=auto -ffunction-sections -fdata-sections \
                     -MMD -MP \
                     -Wall -Wextra -DUNICODE -D_UNICODE \
                     -municode -mwindows
LAUNCHER_CXXFLAGS := $(COMMON_CXXFLAGS) -I$(SRC_DIR)
GUARD_CXXFLAGS    := $(COMMON_CXXFLAGS) -I$(GUARD_DIR)

# -s strips COFF symbol table / DWARF debug trailer so no PE overlay remains
# -Wl,--enable-reloc-section guarantees a populated .reloc table for ASLR on all binutils versions
LDFLAGS := -static -static-libgcc -static-libstdc++ \
           -mwindows -municode -O2 -flto=auto -s \
           -Wl,--gc-sections -Wl,--large-address-aware \
           -Wl,--nxcompat -Wl,--dynamicbase -Wl,--enable-reloc-section

LAUNCHER_LDLIBS := -lole32 -loleaut32 -luuid -lcomctl32 \
                   -lwinhttp -lwininet -lurlmon -lwinmm -lcrypt32 \
                   -lshell32 -lshlwapi -lgdi32 -luser32 -ladvapi32

GUARD_LDLIBS    := -lwininet -lshell32 -luser32 -ladvapi32

LAUNCHER_WINDRESFLAGS := -I$(SRC_DIR) --codepage=65001 -O coff
GUARD_WINDRESFLAGS    := -I$(GUARD_DIR) -I$(SRC_DIR) --codepage=65001 -O coff

.PHONY: all build audit clean

all: $(TARGETS) audit

build: $(TARGETS)

$(LAUNCHER_OBJ_DIR) $(GUARD_OBJ_DIR):
	@mkdir -p $@

$(LAUNCHER_OBJ_DIR)/%.o: $(SRC_DIR)/%.cpp | $(LAUNCHER_OBJ_DIR)
	$(CXX) $(LAUNCHER_CXXFLAGS) -c $< -o $@

$(LAUNCHER_RES): $(LAUNCHER_RC) $(SRC_DIR)/app.manifest $(SRC_DIR)/resource.h data/icon/4399.ico | $(LAUNCHER_OBJ_DIR)
	$(WINDRES) $(LAUNCHER_WINDRESFLAGS) $< -o $@

$(LAUNCHER_TARGET): $(LAUNCHER_OBJS) $(LAUNCHER_RES)
	$(CXX) $(LAUNCHER_OBJS) $(LAUNCHER_RES) -o $@ $(LDFLAGS) $(LAUNCHER_LDLIBS)
	@echo "[BUILD] Built $@ successfully (static 32-bit PE, stripped, NO UPX)."

$(GUARD_OBJ_DIR)/%.o: $(GUARD_DIR)/%.cpp | $(GUARD_OBJ_DIR)
	$(CXX) $(GUARD_CXXFLAGS) -c $< -o $@

$(GUARD_RES): $(GUARD_RC) $(GUARD_DIR)/guard.manifest data/icon/4399.ico | $(GUARD_OBJ_DIR)
	$(WINDRES) $(GUARD_WINDRESFLAGS) $< -o $@

$(GUARD_TARGET): $(GUARD_OBJS) $(GUARD_RES)
	$(CXX) $(GUARD_OBJS) $(GUARD_RES) -o $@ $(LDFLAGS) $(GUARD_LDLIBS)
	@echo "[BUILD] Built $@ successfully (static 32-bit PE, stripped, NO UPX)."

audit: $(TARGETS)
	@echo "[AUDIT] Verifying source/manifest/script version consistency ($(APP_VERSION))..."
	@$(PYTHON) -c 'import re, sys; v = sys.argv[1]; v3 = ".".join(v.split(".")[:3]); checks = [("src/common.h", "APP_VERSION\\s*=\\s*L\"([^\"]+)\"", v3), ("guard/guard_common.h", "GUARD_VERSION\\s*=\\s*L\"([^\"]+)\"", v), ("build.bat", "EXPECTED_VERSION=([^\"\\r\\n]+)", v), ("src/app.manifest", "<assemblyIdentity\\b[^>]*\\bversion=\"([^\"]+)\"", v), ("guard/guard.manifest", "<assemblyIdentity\\b[^>]*\\bversion=\"([^\"]+)\"", v), ("data/flash/把Flash.ocx放这里.txt", "Clean4399Launcher\\s+v([0-9]+\\.[0-9]+\\.[0-9]+)", v3)]; errs = [f"{p}: got {m.group(1) if m else None!r}, expected {e!r}" for p, pat, e in checks for m in [re.search(pat, open(p, encoding="utf-8").read())] if not m or m.group(1) != e]; errs and sys.exit("[AUDIT] Version mismatch:\n  " + "\n  ".join(errs))' "$(APP_VERSION)"
	@echo "[AUDIT] Running automated PE cleanliness audit on $(TARGETS)..."
	$(PYTHON) $(AUDIT_SCRIPT) --expect-version "$(APP_VERSION)" $(LAUNCHER_TARGET) $(GUARD_TARGET)

clean:
	rm -rf $(OBJ_DIR) $(TARGETS)

-include $(LAUNCHER_OBJS:.o=.d) $(GUARD_OBJS:.o=.d)
