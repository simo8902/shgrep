# shgrep

Code search, navigation, edits and a native C++ REPL for coding agents, in one C++26 MCP stdio server (v0.3.0).
ripgrep finds lines. shgrep answers the question the agent asked, in the fewest tokens, and edits the file without breaking it.

## Built on CERN tech

the c++ repl runs on Cling, built at CERN for the Large Hadron Collider's physics analysis.
if it holds up for particle physics, it holds up for our shgrep.

> Rene Brun and Fons Rademakers, ROOT - An Object Oriented Data Analysis Framework,
> Proceedings AIHENP'96 Workshop, Lausanne, Sep. 1996,
> Nucl. Inst. & Meth. in Phys. Res. A 389 (1997) 81-86.

## Compared with rg and tgrep

Same questions, same repositories, measured.

```
3 repos, 64 source-checked questions, MRR@10 (ROCm build)
  shgrep ranked text (dense)    0.804  [0.719-0.883]
  shgrep ranked text (90% mix)  0.725
  rg, count-sorted              0.513
  rg, files                     0.205
  tgrep                         0.170

Nebula, 20 verified questions, answer file shown / median tokens
  rg lines                      20/20   39,000 tokens
  shgrep search, no intent      18/20      206 tokens   MRR 0.51
  shgrep search, with intent    16/20      458 tokens   MRR 0.50
  rgx --compact page 1           5/20      991 tokens   MRR 0.17
```

rg wins raw recall in the second table, at about 190 times the tokens. For an agent, tokens per answer is the cost that counts.
Raw regex latency on a warm index is tgrep's strength: its trigram server beats rg in 17 of its 18 published runs.

| Feature | rg | tgrep | shgrep |
|---|---|---|---|
| Ranked hunks with whole enclosing functions | no | no | yes |
| Dense and lexical fusion, weighted per query | no | no | GPU build |
| Live per-workspace index | no | yes | yes |
| Language-server navigation (definitions, references, renames) | no | no | yes |
| Symbol-scoped, sha256-guarded edits | no | no | yes |
| Line endings and encodings kept on edit | n/a | n/a | yes |
| One call from question to evidence pack | no | no | `investigate` |
| Native C++26 cells over the same tools | no | no | `repl` |

| Measurement | Before | After |
|---|---|---|
| Tool schema tokens | 4,105 | 2,741 (read-only 1,377) |
| Replayed failed agent calls that now succeed | 2% | 92% (119 of 130) |
| `investigate` pack MRR@5, 92 questions | 0.233 | 0.722 |
| Meaning index cold build | about 7 min | 1 min 53 s |
| `read_file` localization acc@5 | 44.3% | 84.5% |

## What it is

| Part | What it does |
|---|---|
| Search | Hyperscan with a Teddy SIMD literal prefilter and PCRE2 JIT fallback, a live per-workspace index, BM25F-ranked hunks with path priors, an optional cross-encoder reranker, and on the GPU build a dense retriever fused per query. |
| Language servers | clangd, Roslyn, tsserver, ty, neocmakelsp and anything in `.shgrep/lsp.json`, behind one `lsp` tool, with a persistent symbol index. |
| Edits | sha256-guarded and symbol-aware. CRLF, LF, CR, mixed endings, UTF-16/32 and BOMs survive. |
| REPL | C++26 cells on CERN's Cling 6.42 (LLVM 22), with the whole tool facade inside the cell. `--read-only` turns it off. |

Tool contracts are generated at build time by a GCC `std::meta` reflection pass over annotated records in `src/tool_contracts.hpp`.
Schemas, JSON codecs, enum wire maps and help text come from one source and cannot drift.

## Tools

`SHGREP_TOOLSET=compact` is the default. Unlisted tool names stay callable.

| Tool | Notes |
|---|---|
| `investigate` | Question to evidence pack. Dense top 10 merged into keyword candidates, one hunk per file first. "every", "all", "list" and "each" questions get a 16-hunk pool. |
| `search` | Ranked by default, `exhaustive` for scan order. The top 3 hunks show their whole function (120 lines, 8000 B, 20000 B per reply). A batch shares 30 KiB. `max_results` up to 100. |
| `search_bytes` | Raw byte patterns. |
| `find_files` | Globs. |
| `read_file` | Up to 16 windows per call in a 62 KB budget. Code windows widen to whole symbols (cap 100 lines). A repeated read at the same revision returns a short note. |
| `list_dir`, `file_info` | Folder listing; size, mtime and sha256. |
| `edit_file` | old_text to new_text. An empty old_text creates or fills an empty file. An edit across two sibling symbols is refused with the `lsp` call to use. |
| `write_file`, `delete_file`, `move_file`, `create_directory` | Guarded. Overwrites name `expected_sha256`. Case-only moves are allowed. |
| `files` | Compact dispatch over the file tools, same guards. |
| `lsp` | `method` plus `arguments`. `navigate` returns body and references in one call. `method=help` lists unlisted fields. |
| `repl` | `calls` for a named batch, `code` for a C++26 cell, or both with `s.batch()` in the cell. |

`SHGREP_TOOLSET=full` lists all 14 tools. Read-only mode lists only the read tools, and every tool carries MCP safety hints.

## Builds

```
build-thin    Windows x64, portable, BM25 only, no GPU (the release build)
build-rocm    Windows, SHGREP_EMBED=ON, llama.cpp and EmbeddingGemma in-process on HIP
build-linux   WSL2 or x86-64 Linux, thin
```

The Windows SDK is ROOT v6-42-00's LLVM 22 with Cling, patched by `tools/patches/cling-6.42-windows.patch`.
`SHGREP_LLVM_ROOT` defaults to `C:/cling-6.42`, and the ORC runtime comes from compiler-rt 22 in that SDK (see `REPL-CLING-PORT.md`). Windows no longer needs LLD.
The Linux build stays on LLVM 23 with clang-repl and is not ported to Cling.
`SHGREP_STL_HARDENING` is on by default. ASan, unsafe-buffer and thread-safety warnings and clang-tidy are optional and off.
The ROCm build fails loudly: if the GPU, HIP or the model is down, ranked search returns the exact cause instead of falling back.

## Running

```
shgrep.exe --root C:\work\repo [--root C:\other ...] [--read-only] [--code-work-only]
shgrep.exe search "TODO|FIXME" --root C:\work\repo
shgrep.exe investigate -q "where does the pool get reset" --root C:\work\repo
shgrep.exe --license
```

1) The first `--root` is the workspace. Only it gets a live index, pathless searches, and warmed language servers. Other roots are searched when named.
2) Progress goes to `.shgrep\index.log`, rewritten at each start. Drive roots and the user profile are never indexed and log to `%LOCALAPPDATA%\shgrep\index.log`.
3) `.shignore` is created empty at start and read after `.gitignore` and `.ignore`, so its rules win.
4) `--code-work-only` (Linux) refuses compiler and build checks and worker exec syscalls. Without the seccomp filter, startup fails closed.

```
SHGREP_TOOLSET            compact | full
SHGREP_READ_ONLY          1 equals --read-only
SHGREP_INDEX_MAX_FILES    default 500000, 0 for no cap
SHGREP_LSP_WARMUP         0 disables background server start
SHGREP_LSP_ROOT           parent folder of the lsp tree
SHGREP_MEANING_WEIGHT     overrides the per-query dense share
SHGREP_MEANING_FUSION     rrf (k=60) instead of the weighted sum
SHGREP_RERANK_PORT        enables the cross-encoder reranker
```

MCP client entry:

```
command = 'C:\tools\shgrep\shgrep.exe'
args    = ['--root', 'C:\work\my-repo']
```

## How it works

| Area | Detail |
|---|---|
| Fusion weight | Identifiers, paths and quoted names rank lexical-first at 0.2. A task in plain words keeps 0.9. |
| Chunks | Symbol chunks plus 40-line sliding windows, step 34. |
| Result cut | Adaptive k at the largest score gap, at least 3 results. |
| Ranked output | Unshown matches are listed by file at the end, up to 60 lines. |
| Fallback | A warming index, the portable build or a failed model gives BM25 results led by `index_status`, never an empty reply. |
| Symbol index | `symbol-names.bin` in `%LOCALAPPDATA%\shgrep` keeps names and outlines, so a restart answers from disk instead of clangd's 2 to 6 s per file. |
| Folder walks | Stop at 90% of `timeout_ms` and return partial results with a `coverage_note`. The next call goes further. |
| Name lookup | `Class::Method`, `Ns::Class/Method` and pasted signatures. A miss retries with fewer scopes, then case-insensitively. |
| C# projects | MSBuild evaluations are cached in `%LOCALAPPDATA%\shgrep\dotnet-evaluations`. The last 8 owning projects are warmed. |
| Literal edits | Need no prior read. The exact byte match is the guard, plus a sha256 check at commit. |
| Line endings | Restored with unique-line anchors and linear-space LCS. |
| Diagnostics | `check=lsp\|compiler\|build\|all` returns parsed GCC, MSVC, CMake and linker diagnostics with real exit codes. |

Language servers are separate downloads:

```
python tools\fetch_lsp.py C:\shared\shgrep
python3 tools/fetch_lsp_linux.py /opt/shgrep --only clangd python
```

The Linux installer pins versions and sha256 hashes and installs no Roslyn, so C# is unavailable on Linux.

## The REPL

On Windows, Cling's front end feeds shgrep's JITLink and COFFPlatform back end.
Unwind tables, C++ exceptions across cells and `atexit` destructors work as in a normal DLL.

| Behavior | Detail |
|---|---|
| Redefinition | A later cell can declare a name again. |
| Failed compile | The cell is undone and the session keeps its declarations. Warnings are off and at most three errors are shown. |
| Missing std header | Added from Clang's standard library table, then the cell compiles once more. |
| Prelude | About 50 standard headers, `fs = std::filesystem` and `std::literals`, precompiled once and reused by later workers. |
| Exceptions | An exception that escapes a statement is that cell's error, named by type. |
| `thread_local` | Emulated TLS, initialized on a thread's first access. |
| Reset | Runs `thread_local` destructors, then globals, with 1 s grace. A timeout terminates the worker without destructors. |
| Memory | One 1 GiB address-space reservation per worker inside a 1 GiB job limit. |
| Sessions | Up to 8. A ninth closes the least recently used idle one. |
| Batches | 32 calls without writes, 8 with a write. |
| Fast path | One facade call with literal arguments skips the compiler. |

Windows needs Visual Studio or Build Tools with desktop C++, a Windows 10/11 SDK, an MSVC toolset matching the build's major.minor version, and a matching x64 VC++ redistributable.
Set `VCToolsInstallDir`, `WindowsSdkDir` and `WindowsSDKVersion` to override discovery.
`shgrep.dat` holds Clang's builtin and Cling's headers, compressed. Workers unpack them to `%TEMP%\shgrep-headers`.
Native cells run with the user's permissions.

Package files, all from the same build:

```
shgrep.exe  shgrep-compiler.dll  shgrep.dat  orc_rt-x86_64.lib  README.txt  tools\fetch_lsp.py  licenses\
```

## License

`shgrep --license` prints the notices in `licenses\`. MSVC, the Windows SDK and Clang's headers keep their own terms.
