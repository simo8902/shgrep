# shgrep

code search, navigation, edits and a native c++ repl for coding agents, in one c++26 mcp stdio server. v0.3.0.
rg finds lines. shgrep answers the question the agent actually asked, in the fewest tokens, and then edits the file without breaking it.

---

## built on CERN tech

the c++ repl runs on Cling, built at CERN for the Large Hadron Collider's physics analysis.
if it holds up for particle physics, it holds up for our shgrep.

> Rene Brun and Fons Rademakers, ROOT - An Object Oriented Data Analysis Framework,
> Proceedings AIHENP'96 Workshop, Lausanne, Sep. 1996,
> Nucl. Inst. & Meth. in Phys. Res. A 389 (1997) 81-86.

---

## vs rg / tgrep / the rest

same questions, same repos, measured. not vibes.

```
3 repos, 64 source-checked questions, MRR@10 (rocm build)
  shgrep ranked text (dense)    0.804  [0.719-0.883]
  shgrep ranked text (90% mix)  0.725
  rg, count-sorted              0.513
  rg, files                     0.205
  tgrep                         0.170

nebula, 20 verified questions, answer file shown / median tokens
  rg lines                      20/20   39,000 tokens
  shgrep search, no intent      18/20      206 tokens   MRR 0.51
  shgrep search, with intent    16/20      458 tokens   MRR 0.50
  rgx --compact page 1           5/20      991 tokens   MRR 0.17
```

rg wins raw recall on the second table. it also hands the agent ~190x the tokens to get there. per agent step, that is the whole game.

what rg and tgrep dont do at all, and shgrep does:

| | rg | tgrep | shgrep |
|---|---|---|---|
| ranked hunks w/ whole enclosing functions | no | no | yes |
| dense + lexical fusion, picked per query | no | no | gpu build |
| live per-workspace index | no | yes | yes |
| language-server navigation (defs, refs, renames) | no | no | yes |
| symbol-scoped, sha256-guarded edits | no | no | yes |
| line endings + encodings preserved on edit | n/a | n/a | yes |
| one-call question → evidence pack | no | no | `investigate` |
| native c++26 cells over the same tools | no | no | `repl` |

raw regex latency on a warm index is tgrep's fight (its trigram server beats rg in 17 of 18 of its own runs). shgrep's fight is answers per token.

---

## what it is

one process, four parts:

- **search** — hyperscan (teddy simd literal prefilter, block + stream mode) with pcre2 jit fallback, live per-workspace index, ranked hunks via BM25F (name weight 2.0, saturated field-weighted tf), path priors (tests/docs 0.5, generated/vendored/minified/lockfiles 0.25 unless the intent asks), optional cross-encoder rerank over a port, and on the gpu build a dense "meaning" retriever fused per query.
- **lsp bridge** — clangd, roslyn, tsserver, ty, neocmakelsp, plus anything in `.shgrep/lsp.json`, behind one `lsp` tool. persistent symbol index, mtime-then-hash change detection, roslyn projects added and evicted without restarting the server.
- **edits** — sha256-guarded, symbol-span-aware, line-ending-preserving. CRLF, LF, CR and mixed files survive. UTF-16/32 and BOMs survive.
- **repl** — c++26 cells on CERN's Cling 6.42 (LLVM 22), JITLink + COFFPlatform on Windows, with the whole tool facade inside the cell. A later cell can redefine a name; a cell that fails to compile is undone and the session stays. native code, OS access. `--read-only` turns it off.

tool contracts are generated at build time by a gcc `std::meta` reflection pass over annotated records (`src/tool_contracts.hpp`). schemas, json codecs, enum wire maps and help text come from one source and cant drift.

---

## toolsets

`SHGREP_TOOLSET=compact` is default. flat names stay callable, they are just not listed (prompt cache, schema tokens).

| tool | notes |
|---|---|
| `investigate` | question → pack. dense top-10 merged into keyword candidates, one hunk per file first, enumeration questions ("every", "all", "list", "each") get a 16-hunk pool |
| `search` | ranked by default, `exhaustive` = scan order. top 3 hunks expand to the whole function (120 lines / 8000 B, 20000 B per reply). batch shares 30 KiB. `max_results` ≤ 100 |
| `search_bytes` | raw byte patterns |
| `find_files` | globs, `pattern` aliased |
| `read_file` | ≤ 16 windows per call sharing a 62 KB inline budget. code windows widen to whole symbols (cap 100). repeat read at the same revision = short note, ask again = lines |
| `list_dir` | folder listing |
| `file_info` | size, mtime, sha256 |
| `edit_file` | old_text/new_text, `""` old_text creates or fills an empty file. edits crossing two sibling symbols are refused with the lsp call to use |
| `write_file` | `overwrite=true`, refusal names `expected_sha256` |
| `delete_file` / `move_file` / `create_directory` | guarded, case-only moves allowed |
| `files` | compact op dispatch over the file tools, same guards |
| `lsp` | `method` + `arguments`. `navigate` = body + refs in one call. `method=help` with a topic lists unlisted fields |
| `repl` | `calls` (named batch), `code` (c++26 cell), or both → `s.batch()` in the cell |

`SHGREP_TOOLSET=full` lists all 14. read-only lists only the read side; every tool carries `readOnlyHint`, `destructiveHint`, `openWorldHint`, `idempotentHint`.

---

## builds

```
build-thin    windows x64, portable, BM25 only, no gpu. the one u ship
build-rocm    windows, SHGREP_EMBED=ON, llama.cpp + EmbeddingGemma in-process on HIP
build-linux   wsl2 / x86-64 linux thin. native ELF JIT
```

- Cling SDK: ROOT v6-42-00's LLVM 22 with Cling, patched by `tools/patches/cling-6.42-windows.patch`, x86 backend only. `SHGREP_LLVM_ROOT` defaults to `C:/cling-6.42`; the ORC runtime comes from compiler-rt 22 installed into it (REPL-CLING-PORT.md).
- `SHGREP_ORC_RUNTIME` stages `orc_rt-x86_64.lib` beside the exe (llvm 23's name for the ORC runtime).
- `SHGREP_STL_HARDENING` on by default. `SHGREP_PGO=GENERATE|USE` needs `clang_rt.profile`.
- optional target-private ASan, unsafe-buffer and thread-safety warnings, src-only clang-tidy. all off by default.
- the rocm build fails loud: gpu, hip or model down → ranked search errors with the exact cause. no silent cpu or BM25 fallback, by design.

compile db: `build-thin` on windows, `build-linux` under wsl. payloads never mix across OSes.

---

## running

```
shgrep.exe --root C:\work\repo [--root C:\other ...] [--read-only] [--code-work-only]
shgrep.exe search "TODO|FIXME" --root C:\work\repo
shgrep.exe investigate -q "where does the pool get reset" --root C:\work\repo
shgrep.exe --license
```

1) first `--root` is the workspace. only it gets a live index, pathless searches cover only it, only its servers warm up. other roots are searched when named.
2) drive roots and the user profile are never indexed; their log is `%LOCALAPPDATA%\shgrep\index.log`. otherwise `.shgrep\index.log`, rewritten each start, every client message and shutdown step timestamped.
3) `.shignore` is created empty at start, read after `.gitignore` and `.ignore`, so its rules win. language servers keep their own rules.
4) `--code-work-only` (linux) refuses compiler/build checks and worker exec syscalls. no seccomp filter → startup fails closed.

```
SHGREP_TOOLSET            compact | full
SHGREP_READ_ONLY          1 == --read-only
SHGREP_REQUIRE_INTENT     1 restores the old intent gate
SHGREP_INDEX_MAX_FILES    default 500000, 0 = no cap
SHGREP_WORKERS            scan threads
SHGREP_TEDDY              teddy prefilter toggle
SHGREP_DB_CACHE           hyperscan db cache
SHGREP_DEFER_CLOSE        deferred handle close queue
SHGREP_LSP_WARMUP         0 = no background server start
SHGREP_LSP_ROOT           parent of the lsp/ tree
SHGREP_LSP_INDEX          none = clangd without background index
SHGREP_SEARCH_LSP_POLICY  upgrade (default) | status
SHGREP_CLANGD_LOG         clangd log path
SHGREP_MEANING_WEIGHT     override the per-query dense share
SHGREP_MEANING_FUSION     rrf (k=60) instead of weighted sum
SHGREP_MEANING_CHUNK_CHARS 400-4000, default 1200, part of the index profile
SHGREP_MEANING_MAX_FILES  default 5000
SHGREP_EMBED_MODEL / _PROMPTS / _QUERY_PREFIX / _DOC_PREFIX / _MAX_TOKENS
SHGREP_RERANK_PORT / _RETRY_MS / _POOL / _BUDGET_MS
SHGREP_RANK_SCAN_LIMIT / _RETURN / _PER_FILE
SHGREP_LATENCY_TRACE / SHGREP_EDIT_TIMING_FILE / SHGREP_REPL_CRASH_TRACE
```

mcp client entry:

```
command = 'C:\tools\shgrep\shgrep.exe'
args    = ['--root', 'C:\work\my-repo']
```

---

## search internals

- dense share is picked per query (`meaning_weight_for`): identifiers, paths and quoted names go lexical-first at 0.2, a task in plain words keeps 0.9. fusion hurts 13-48% of queries when one retriever already covers them (2610.30612, 2610.24341).
- chunks = symbol chunks + sliding windows (40 lines, step 34). symbol-only units lose 3.6-5.6 pp (2605.04763). `meaning.idx` saved_version 5; older indexes rebuild.
- adaptive-k cuts at the largest score gap, ≥ 3 results, keeps the limit when the gap < 0.01 (2506.08479).
- ranked output ends with unshown matched lines grouped by file, ≤ 60 lines / 4 KiB (2609.08355). the best hunk of each of the first 3 files lists ≤ 3 nearby functions or types with line ranges.
- scan-order hits get `[in <signature> | lines A-B]` when the enclosing block changes.
- index warming, portable build or dead model → BM25 keyword fallback led by `index_status`. never an empty reply.

---

## lsp

- `symbol-names.bin` v2 in `%LOCALAPPDATA%\shgrep`: names, full outlines, sha256, size/mtime stamp. atomic temp-then-replace, at most every 30 s. a restarted server answers from disk instead of asking clangd at 2-6 s per file.
- name layer ≤ 4,000,000 names, never evicted by outlines; outlines LRU. a file is read only if one of its names contains the pattern's last component.
- folder walks stop at 90% of `timeout_ms` and return partial with a `coverage_note`. the next call goes further.
- `name_path` takes `Class::Method`, `Ns::Class/Method`, pasted signatures, `class OrdersController`. a miss retries with leading scopes dropped, then split on `.` `->` `#`, then case-insensitive.
- c#: msbuild evaluations cached in `%LOCALAPPDATA%\shgrep\dotnet-evaluations`, keyed on project bytes, config files and installed sdks, ≤ 8192 files. the last 8 owning projects per root set are warmed.
- non-managed servers stop after 5 idle minutes and restart on use. `lsp.status` shows pid and private/working-set/peak memory.
- servers are separate downloads:

```
python tools\fetch_lsp.py C:\shared\shgrep
python3 tools/fetch_lsp_linux.py /opt/shgrep --only clangd python
```

the linux installer pins versions and sha256, uses no github api, runs no npm scripts and installs no roslyn. c# on linux is unavailable.

---

## edits

- literal `old_text` edits need no prior read: the exact match against current bytes is the guard, and the commit-time sha256 check stays. regex, whole-body, insert, line, rename, delete, move and overwrite still need the read.
- line endings restored with ordered unique-line anchors + linear-space LCS on repeated gaps. no quadratic matrix. a large changed middle splits at lines unique to both sides; the rest is labelled a coarse diff.
- `replace_symbol_body` ending in `;` replaces the declaration's `;` too. no `;;`.
- `check=lsp|compiler|build|all` returns parsed gcc/msvc/cmake/linker diagnostics with real exit codes. a missing include is reported once, not with its follow-on errors.

---

## the repl

**windows ORC JIT is done.** the one-DLL-per-cell executor is gone (`repl_dll_executor.*` deleted). cells go clang → JITLink → LLVM's COFFPlatform, in memory, inside the worker. linux runs clang's native ELF JIT.

- unwind tables, c++ exceptions across cells and `atexit` destructors behave like a normal dll.
- `thread_local` = emulated TLS. dynamic `thread_local` initializers run on a thread's first access. thread-safe statics on the worker side.
- an exception escaping a cell statement is that cell's error, named by type. the session keeps its declarations; later statements of that cell dont run.
- one execution thread persists across cells. normal reset runs that thread's `thread_local` destructors, then cell globals' destructors, then exits. cooperative shutdown, 1 s grace.
- timeouts and stuck shutdowns terminate the worker; destructors are not guaranteed.
- compiler errors and JIT link failures (undefined symbol etc.) reset the session, with clang's and the jit linker's messages.
- JIT code, data and tables share one 1 GiB address-space reservation per worker, committed on use, inside the worker's 1 GiB job limit. linux: a 1 GiB virtual-address limit instead.
- ≤ 8 sessions; a 9th closes the least recently used idle one.
- batches: 32 calls without writes, 8 with a write.
- one facade call with literal arguments skips the compiler. `{key: value}` is rewritten to `{{"key", value}}` before compiling.

windows needs VS or Build Tools with desktop c++, a win10/11 sdk, an msvc toolset matching the build's major.minor (patch may differ) and a matching x64 vc++ redist. cells use the shared runtime; `shgrep.exe` and `shgrep-compiler.dll` keep static ones. only scalars and caller-owned bytes cross the compiler dll boundary. override discovery with `VCToolsInstallDir`, `WindowsSdkDir`, `WindowsSDKVersion`.

package, all from the same build:

```
shgrep.exe  shgrep-compiler.dll  shgrep.dat  orc_rt-x86_64.lib  README.txt  tools\fetch_lsp.py  licenses\
```

`shgrep.dat` = clang's builtin x86 headers, compressed, read through a vfs, never extracted. 92 MB → 529 KB.

native cells run with the user's permissions.

---

## more numbers

every line in `version_history.md` is a change, a paper id or a measurement.

```
tool schema tokens          4,105 → 2,741 (-33%), read-only 1,377
replayed failed calls       2% → 77% → 92% (119/130)
investigate pack MRR@5      0.233 → 0.722 (92 questions)
meaning MRR@10 nebula       0.838, 16/20 hit@1, 554 tokens
shgrep src MRR@10           meaning 0.920, 90% mix 0.955
roslyn per-call sync        ~2 s full reread → watcher-driven
meaning index cold build    ~7 min → 1 min 53 s (outline batching)
read_file localization      acc@5 44.3% → 84.5% (2606.22417)
```

papers: 2405.15793 2506.08479 2508.21433 2601.16746 2602.20048 2603.05344 2604.26102 2605.04763 2606.22417 2608.13568 2608.29460 2609.08355 2609.30725 2610.15093 2610.24341 2610.30612 2311.07107.

---

## license

`shgrep --license` prints the notices in `licenses\`. msvc, the windows sdk and clang's headers keep their own terms.
