# MSVC compiler cache for the unsigned portable build

The Kanade validation workflow enables the cache on pushes to `master` and
manual runs by default. Dispatch with `compiler_cache=false` to skip all cache
steps and compiler wrapping while still building with `jom -j2`.

For the unsigned Kanade Windows x64 package only, set both
`MOONLIGHT_KANADE_PORTABLE_JOM=1` and `MOONLIGHT_SCCACHE=1` in the environment
of `scripts\build-arch.bat release x64`, with `SIGN` unset. Put the real
`sccache.exe` on `PATH`; `cl.exe`, `link.exe`, and `lib.exe` come from the
existing Visual Studio environment. Leave `CL` and `_CL_` unset so they cannot
inject compiler flags invisibly. Do not set the cache flag for signed
packaging or other build jobs. Unset it (or use any value other than `1`),
and regenerate the makefiles from a clean build directory, to revert.

From the `moonlight-qt` root, audit the cache-enabled build's generated files after
jom has generated the child release makefiles:

```text
python scripts/ci/audit_msvc_cache.py build/build-x64-release
```

The audit does not execute qmake, a compiler, or a linker. It checks for
`sccache cl`, non-batch compiler rules, `/Z7` and `/GL`, and direct linking
with `/DEBUG /LTCG`. Use `sccache --show-stats` and inspect the linker PDBs
and package on the runner to confirm actual cacheability and output; the
makefiles alone cannot prove cache hits, symbol contents, or speedup.

Qt's [`default_post.prf`](https://github.com/qt/qtbase/blob/v6.12.0/mkspecs/features/default_post.prf)
copies the release-with-debuginfo flags after project evaluation. Its
[MSVC makefile generator](https://github.com/qt/qtbase/blob/v6.12.0/qmake/generators/win32/msvc_nmake.cpp)
honors `no_batch` and appends `/Fd` later when `debug_info` is enabled.
Keep that bookkeeping and the linker's default output PDB: `/Fd` on a `/Z7`
compile does not turn on `/Zi`, and the [sccache MSVC parser](https://github.com/mozilla/sccache/blob/main/src/compiler/msvc.rs)
only tracks that compiler PDB as an output with `/Zi` or `/ZI`. The cache-enabled build
does not produce the baseline compiler PDBs (including those for static
libraries). [Microsoft's `/Z7` and `/DEBUG` documentation](https://learn.microsoft.com/en-us/cpp/build/reference/z7-zi-zi-debug-information-format)
explains embedded compiler debug info and production of the final linker PDB.
See also the [sccache MSVC usage notes](https://github.com/mozilla/sccache#usage).
