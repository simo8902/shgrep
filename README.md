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
3 repos, 64 source-checked questions, MRR@10 (GPU build)
  shgrep ranked text (dense)    0.804  [0.719-0.883]
  shgrep ranked text (90% mix)  0.725
  rg, count-sorted              0.513
  rg, files                     0.205
  tgrep                         0.170

Nebula engine, 20 verified questions, answer file shown / median tokens
  rg lines                      20/20   39,000 tokens
  shgrep search, no intent      18/20      206 tokens   MRR 0.51
  shgrep search, with intent    16/20      458 tokens   MRR 0.50
  rgx --compact page 1           5/20      991 tokens   MRR 0.17
```

rg wins raw recall in the second table, at about 190 times the tokens. For an agent, tokens per answer is the cost that counts.
Raw regex latency on a warm index is tgrep's strength: its trigram server beats rg in 17 of its 18 published runs.
The whole tool list costs 2,741 schema tokens per agent step, or 1,377 in read-only mode.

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

## What it is

| Part | What it does |
|---|---|
| Search | Hyperscan with PCRE2 fallback, a live index of the workspace, and BM25F-ranked hunks. The GPU build adds a dense retriever. When the index is warming or the model is unavailable, keyword results still come back, never an empty reply. |
| Language servers | clangd, Roslyn, tsserver, ty, neocmakelsp and anything in `.shgrep/lsp.json`, behind one `lsp` tool. Symbols are found by `Class::Method`, `Ns::Class/Method` or a pasted signature. Large folder searches return partial results with a `coverage_note`, and the next call goes further. |
| Edits | sha256-guarded and symbol-aware. CRLF, LF, CR, mixed endings, UTF-16/32 and BOMs survive. `check=lsp\|compiler\|build\|all` returns parsed compiler diagnostics after an edit. |
| REPL | C++26 cells on CERN's Cling, with the whole tool API inside the cell. `--read-only` turns it off. |

## Tools

| Tool | Notes |
|---|---|
| `investigate` | Question to evidence pack: ranked candidates and one hunk per file. |
| `search` | Ranked by default, `exhaustive` for scan order. The top 3 hunks show their whole function. `max_results` up to 100. |
| `search_bytes` | Raw byte patterns. |
| `find_files` | Globs. |
| `read_file` | Up to 16 windows per call. Code windows widen to whole symbols, up to 100 lines. |
| `list_dir`, `file_info` | Folder listing; size, mtime and sha256. |
| `edit_file` | old_text to new_text. An empty old_text creates or fills an empty file. |
| `write_file`, `delete_file`, `move_file`, `create_directory` | Guarded file changes. |
| `files` | One tool for all file operations, same guards. |
| `lsp` | `method` plus `arguments`. `navigate` returns body and references in one call. `method=help` lists every field. |
| `repl` | `calls` for a batch of tool calls, `code` for a C++26 cell, or both. |

`SHGREP_TOOLSET=compact` (the default) lists the main tools. `SHGREP_TOOLSET=full` lists all 14.

## Downloads

| Package | Contents |
|---|---|
| Windows x64 ZIP | `shgrep.exe`, `shgrep-compiler.dll`, `shgrep.dat`, `orc_rt-x86_64.lib`, `README.txt`, `tools\fetch_lsp.py`, `licenses\`, plus a `.sha256` checksum |
| Linux x86-64 archive | `shgrep`, `libshgrep-compiler.so`, `shgrep.dat`, `tools/`, `licenses/`, `runtime-dependencies.txt` and a guide |

Keep every file from the same release together. Windows needs Windows 8 or later.

## Running

```
shgrep.exe --root C:\work\repo [--root C:\other ...] [--read-only]
shgrep.exe search "TODO|FIXME" --root C:\work\repo
shgrep.exe investigate -q "where does the pool get reset" --root C:\work\repo
shgrep.exe --license
```

MCP client entry:

```
command = 'C:\tools\shgrep\shgrep.exe'
args    = ['--root', 'C:\work\my-repo']
```

1) The first `--root` is the workspace. Only it gets a live index, pathless searches and warmed language servers. Other roots are searched when named.
2) Progress goes to `.shgrep\index.log` in the workspace. Drive roots and the user profile are never indexed.
3) `.shignore` is created empty at start. It uses `.gitignore` syntax and its rules win over `.gitignore` and `.ignore`.

```
SHGREP_TOOLSET            compact | full
SHGREP_READ_ONLY          1 equals --read-only
SHGREP_INDEX_MAX_FILES    default 500000, 0 for no cap
SHGREP_LSP_WARMUP         0 disables background server start
SHGREP_LSP_ROOT           parent folder of the lsp tree
```

Language servers are separate downloads. Run the script on a connected PC, then copy the `lsp` folder beside shgrep for offline use:

```
python tools\fetch_lsp.py C:\shared\shgrep
python3 tools/fetch_lsp_linux.py /opt/shgrep --only clangd python
```

C# is not available on Linux.

## The REPL

| Behavior (Windows) | Detail |
|---|---|
| Redefinition | A later cell can declare a name again. |
| Failed compile | The cell is undone and the session keeps its declarations. At most three errors are shown. |
| Missing std header | Added automatically, then the cell compiles once more. |
| Prelude | About 50 standard headers, `fs = std::filesystem` and `std::literals`, ready in every cell. |
| Exceptions | Work across cells. One that escapes a statement is that cell's error, named by type. |
| Timeouts | Terminate the worker. Destructors are not guaranteed. |
| Memory | 1 GiB per worker. |
| Sessions | Up to 8. A ninth closes the least recently used idle one. |
| Batches | 32 calls without writes, 8 with a write. |

Windows needs Visual Studio or Build Tools with desktop C++, a Windows 10/11 SDK, an MSVC toolset matching the release's major.minor version, and the x64 VC++ redistributable.
Set `VCToolsInstallDir`, `WindowsSdkDir` and `WindowsSDKVersion` to pick specific installations.
Linux needs native C/C++ development headers and the matching C++ standard library.
Native cells run with the user's permissions.

## License

`shgrep --license` prints the notices in `licenses\`. MSVC, the Windows SDK and Clang's headers keep their own terms.


## Claude 6h session usage 
```
Range: 12-08 18:34 -> now (local time)  |  log files: 9  |  sessions: 8

TOTALS
Src     Sess  Prompts  Steps  Tools  Err  Fresh  C.write  C.read   Out  Think  Avg ctx  Peak ctx  W-tok  Active
------  ----  -------  -----  -----  ---  -----  -------  ------  ----  -----  -------  --------  -----  ------
claude     8       61    647    673   49   1.3k     1.8M  112.1M  432k   197k     176k      364k  17.1M   3h19m
claude: 98% of all tokens are cache re-reads of old context.
claude: 10.6 steps per prompt; 11.0 tool calls per prompt.
claude: tool output ~575k tok entered context and was re-sent as ~31.6M tok.

CLAUDE 5-HOUR BLOCKS (Claude logs hold no limit %; compare W-tok between blocks)
Block              Steps  Prompts  Fresh  C.write  C.read   Out  W-tok  Peak ctx  Busiest session
-----------------  -----  -------  -----  -------  ------  ----  -----  --------  ---------------
12-08 19:00-00:00    637       60   1.3k     1.8M  111.6M  428k  16.9M      364k  9bb53f31 (33%)
12-09 00:00-05:00     10        1     22      38k    508k  3.3k   144k       60k  81b29a39 (100%)

SESSIONS (top 15 by load; sub-agents included)
Start        Src     Session   Project            Active  Prompts  Steps  Subs  Tools  Err  Fresh  C.write  C.read   Out  Peak ctx  W-tok  5h %  Model
-----------  ------  --------  -----------------  ------  -------  -----  ----  -----  ---  -----  -------  ------  ----  --------  -----  ----  -----------------
12-08 20:37  claude  9bb53f31  shgrep             51m31s       20    199     0    228    5    400     332k   43.8M  117k      360k   5.6M  -     claude-opus-5-5
12-08 20:27  claude  daf905df  rust-experimental  34m49s        5    145     0    144   12    292     580k   26.2M  134k      364k   4.5M  -     claude-opus-5-5
12-08 19:03  claude  51dc55b4  rust-experimental  47m42s       19    111     0     98   10    224     353k   22.2M   89k      362k   3.4M  -     claude-sonnet-5-5
12-08 22:11  claude  441ab9fd  rust-experimental  26m46s       10     54     0     52    3    114     171k    7.0M   34k      194k   1.2M  -     claude-opus-5-5
12-08 21:08  claude  f15cbd9b  rust-experimental  9m38s         2     57     0     58   10    118     135k    6.0M   21k      158k   980k  -     claude-opus-5-5
12-08 23:02  claude  0b035d8c  rust-experimental  15m17s        3     38     0     43    4     78     132k    3.5M   18k      155k   702k  -     claude-opus-5-5
12-08 23:02  claude  564d965d  rust-experimental  9m30s         1     33     0     39    4     68     109k    2.8M   16k      133k   577k  -     claude-opus-5-5
12-09 00:30  claude  81b29a39  rust-experimental  4m00s         1     10     0     11    1     22      38k    508k  3.3k       60k   144k  -     claude-opus-5-5

TOOLS (sorted by Sent = output size x steps that re-sent it)
Src     Tool                                 Calls  Err  Avg time  Max time  Total time  Out ~tok  Avg ~tok  Sent ~tok
------  -----------------------------------  -----  ---  --------  --------  ----------  --------  --------  ---------
claude  mcp__shgrep__repl                      183   23      1.7s     46.0s       5m05s      233k      1.3k      11.0M
claude  Bash:sed                                37    0      0.1s      2.2s        4.8s       36k       966       4.8M
claude  Read                                    49    3      0.0s      0.3s        2.4s       39k       805       4.0M
claude  mcp__shgrep__search                     72    0      4.7s     23.6s       5m42s      101k      1.4k       2.6M
claude  Grep                                    25    1      0.1s      0.3s        1.7s       20k       784       2.6M
claude  mcp__ida__execute_python                71    2      0.2s      1.1s       13.5s       48k       680       2.0M
claude  Bash:grep                               35    1      2.4s     1m22s       1m25s      9.8k       279       1.4M
claude  mcp__shgrep__read_file                  30    0      0.2s      1.4s        6.0s       40k      1.3k       997k
claude  mcp__shgrep__files                      39   10      0.2s      1.2s        9.0s       26k       664       461k
claude  Bash:wc                                  1    0      0.1s      0.1s        0.1s      2.1k      2.1k       411k
claude  Bash:sqlite3                             8    1      0.3s      0.4s        2.7s      3.2k       396       187k
claude  Bash:awk                                 2    0      0.2s      0.2s        0.4s      1.4k       718       172k
claude  mcp__serena__initial_instructions        1    0     38.3s     38.3s       38.3s      2.3k      2.3k       159k
claude  mcp__serena__serena_repl                 6    0      1.7s      8.9s       10.4s      2.3k       384       149k
claude  Bash:for                                 2    0      0.4s      0.7s        0.9s       778       389       141k
claude  Edit                                    56    1      1.1s      5.6s       1m03s      1.5k        26       133k
claude  Bash:cat                                 1    0      0.8s      0.8s        0.8s       682       682       129k
claude  mcp__shgrep__investigate                 2    0     10.5s     10.5s       21.0s      2.6k      1.3k        82k
claude  PowerShell:get-ciminstance               2    0      0.5s      0.6s        1.0s       496       248        80k
claude  Bash:python                              9    0      0.4s      0.6s        3.9s       704        78        58k
claude  ToolSearch                              14    0      0.0s      0.0s        0.1s       408        29        19k
claude  mcp__shgrep__edit_file                   4    0      0.4s      1.4s        1.8s      2.3k       584        16k
claude  mcp__ida__open_database                  3    0      3.2s      9.6s        9.7s       254        84        12k
claude  mcp__codebase-memory__list_projects      2    0      2.6s      2.6s        5.1s       322       161        11k
claude  Bash:wsl                                 2    0      3.5s      6.7s        7.0s        64        32       7.9k
claude  Bash:timeout                             1    1     15.0s     15.0s       15.0s        56        56       6.7k
claude  Write                                    2    1      0.2s      0.3s        0.3s        90        45       6.2k
claude  Bash:ls                                  1    1      0.1s      0.1s        0.1s        50        50       6.0k
claude  mcp__ida__list_databases                 6    0      0.3s      1.6s        1.8s       103        17       3.4k
claude  PowerShell:$p                            1    0      4.5s      4.5s        4.5s        24        24       2.9k

BIGGEST TOOL OUTPUTS
Sent ~tok  ~tok  Steps  Src     Tool                 Detail                                                                  Session   Time
---------  ----  -----  ------  -------------------  ----------------------------------------------------------------------  --------  -----------
     978k  5.0k    194  claude  Read                 C:\Users\Simeon\Documents\shgrep\src\embed.cpp [1+400]                  9bb53f31  12-08 20:38
     909k  4.7k    193  claude  Grep                 require_loom|embed_query|embed_documents|embedder_state|warm|SHGREP...  9bb53f31  12-08 20:38
     733k  7.4k     99  claude  mcp__shgrep__repl    {"calls": [{"method": "fs.find_files", "arguments": {"pattern": "*....  51dc55b4  12-08 19:05
     527k  3.0k    176  claude  Read                 C:\Users\Simeon\Documents\shgrep\src\edit.cpp [520+200]                 9bb53f31  12-08 20:39
     523k  2.7k    191  claude  Grep                 check_rank_request|struct LoopbackFailure|class EmbedFailure|struct...  9bb53f31  12-08 20:38
     457k  2.7k    168  claude  Bash:sed             cd /c/Users/Simeon/Documents/shgrep/src && sed -n 8895,8940p lsp.cp...  9bb53f31  12-08 20:49
     411k  2.1k    198  claude  Bash:wc              wc -l shgrepmoreprodissues.txt && head -c 20000 shgrepmoreprodissue...  9bb53f31  12-08 20:37
     403k  3.8k    105  claude  mcp__shgrep__repl    {"calls": [{"method": "fs.search", "arguments": {"pattern": "(?i)(s...  51dc55b4  12-08 19:04
     376k  6.8k     55  claude  mcp__shgrep__repl    {"calls": [{"method": "fs.search", "arguments": {"pattern": "(?i)qu...  daf905df  12-08 20:33
     362k  1.8k    196  claude  Grep                 (?i)loom @ C:\Users\Simeon\Documents\shgrep                             9bb53f31  12-08 20:37
     358k  1.9k    192  claude  Read                 C:\Users\Simeon\Documents\shgrep\src\rank.cpp [140+110]                 9bb53f31  12-08 20:38
     355k  2.0k    179  claude  Bash:sed             sed -n 8760,8880p lsp.cpp                                               9bb53f31  12-08 20:39
     347k  6.4k     54  claude  mcp__shgrep__search  {"queries": [{"pattern": "rcammo|_default", "intent": "skill varian...  f15cbd9b  12-08 21:10
     345k  2.0k    174  claude  Bash:sed             sed -n 1,60p line_endings.hpp; sed -n 100,200p edit.cpp                 9bb53f31  12-08 20:39
     338k  9.1k     37  claude  mcp__shgrep__repl    {"calls": [{"method": "fs.search", "arguments": {"pattern": "2026-1...  daf905df  12-08 20:35

SLOWEST TOOL CALLS
 Time  Src     Tool                               Detail                                                                  Session   Started
-----  ------  ---------------------------------  ----------------------------------------------------------------------  --------  -----------
1m22s  claude  Bash:grep                          cd /c/Users/Simeon/Documents/shgrep && grep -rn -E "no occurrences ...  9bb53f31  12-08 20:47
46.0s  claude  mcp__shgrep__repl                  {"calls": [{"method": "edit.replace_in_symbol", "arguments": {"rela...  daf905df  12-08 21:01
38.3s  claude  mcp__serena__initial_instructions                                                                          9bb53f31  12-08 21:16
37.9s  claude  mcp__clangd__initialize            C:\Users\Simeon\Documents\shgrep                                        9bb53f31  12-08 21:16
23.6s  claude  mcp__shgrep__search                where the client export folder is resolved and whether quests.pbxml...  0b035d8c  12-08 23:04
23.6s  claude  mcp__shgrep__search                where the client export folder is resolved and whether quests.pbxml...  564d965d  12-08 23:04
17.4s  claude  mcp__shgrep__repl                  {"calls": [{"method": "edit.insert_before_symbol", "arguments": {"p...  51dc55b4  12-08 19:43
15.0s  claude  Bash:timeout                       timeout 590 python "C:/Users/Simeon/AppData/Local/Temp/claude/s/222...  9bb53f31  12-08 20:53
14.6s  claude  mcp__shgrep__repl                  {"calls": [{"method": "lsp.read_symbol", "arguments": {"relative_pa...  daf905df  12-08 20:55
14.1s  claude  mcp__shgrep__search                {"queries": [{"pattern": "sequences", "intent": "server serving or ...  f15cbd9b  12-08 21:10
13.1s  claude  mcp__shgrep__repl                  {"calls": [{"method": "edit.replace_in_symbol", "arguments": {"rela...  daf905df  12-08 21:00
12.2s  claude  mcp__shgrep__search                {"queries": [{"pattern": "rootkey|-rootkey|ROOT_KEY_FILE", "intent"...  441ab9fd  12-08 22:31
11.9s  claude  mcp__shgrep__search                {"queries": [{"pattern": "Rc<|RefCell<|Cell<", "intent": "non threa...  441ab9fd  12-08 22:17
11.9s  claude  mcp__shgrep__search                {"queries": [{"pattern": "self\\.db\\.", "intent": "store connectio...  441ab9fd  12-08 22:18
11.1s  claude  mcp__shgrep__search                {"queries": [{"pattern": "rootkey|httpnz|-server|-host |-loginserve...  441ab9fd  12-08 22:31

BIGGEST CONTEXT JUMPS (measured growth between two steps; ~tok of the inputs that caused it)
Time         Src     Session   Growth  Ctx after  Fed by
-----------  ------  --------  ------  ---------  ----------------------------------------------------------------------
12-08 20:35  claude  daf905df    +21k       215k  mcp__shgrep__repl(9.1k)
12-08 19:05  claude  51dc55b4    +16k        91k  mcp__shgrep__repl(7.4k), silent_turn_reminder(24)
12-08 20:33  claude  daf905df    +13k       142k  mcp__shgrep__repl(6.8k)
12-08 20:33  claude  daf905df    +12k       125k  mcp__ida__execute_python(4.6k)
12-08 21:10  claude  f15cbd9b    +12k        65k  mcp__shgrep__search(6.4k)
12-08 19:34  claude  51dc55b4    +12k       300k  mcp__shgrep__repl(5.4k)
12-08 19:16  claude  51dc55b4    +11k       193k  mcp__shgrep__repl(4.8k)
12-08 20:33  claude  daf905df   +9.4k       109k  mcp__ida__execute_python(3.3k)
12-08 23:06  claude  0b035d8c   +9.1k       129k  mcp__shgrep__files(5.0k)
12-08 23:06  claude  564d965d   +9.1k       129k  mcp__shgrep__files(5.0k)
12-08 20:49  claude  daf905df   +8.9k       324k  mcp__shgrep__repl(3.8k)
12-08 19:40  claude  51dc55b4   +8.9k       327k  mcp__shgrep__repl(4.2k)
12-08 20:33  claude  daf905df   +8.5k       155k  mcp__shgrep__repl(4.5k)
12-08 19:04  claude  51dc55b4   +8.4k        62k  mcp__shgrep__repl(3.8k), UserPromptSubmit(2.3k), UserPromptSubmit(111)
12-08 20:38  claude  9bb53f31   +8.2k        71k  Grep(4.7k), Grep(213)

PROMPTS, HOOKS AND ATTACHMENTS
Src     Kind    Name                    Count  ~tok  Avg ~tok  Sent ~tok
------  ------  ----------------------  -----  ----  --------  ---------
claude  attach  prompt_snapshot            18  211k       12k      15.0M
claude  hook    UserPromptSubmit           90   87k       968       3.3M
claude  attach  instructions                9   45k      5.0k       3.2M
claude  hook    SessionStart:startup       22   34k      1.6k       2.3M
claude  attach  skill_listing               9   21k      2.4k       1.5M
claude  attach  deferred_tools_delta       13   17k      1.3k       1.2M
claude  attach  mcp_instructions_delta     12   16k      1.3k       1.2M
claude  attach  agent_listing_delta         9   11k      1.2k       768k
claude  attach  deferred_tools_record     116   13k       108       611k
claude  prompt  user prompt                61  6.8k       111       310k
claude  hook    SessionStart:compact        3  4.6k      1.5k       247k
claude  attach  session_context             9  1.4k       154       176k
claude  attach  environment                22  1.4k        63       145k
claude  attach  silent_turn_reminder       53  1.3k        24        79k
claude  attach  model                       9   353        39        25k

MODELS
Src     Model              Steps  Fresh  C.write  C.read   Out  Think  W-tok
------  -----------------  -----  -----  -------  ------  ----  -----  -----
claude  claude-opus-5-5      536   1.1k     1.5M   89.9M  343k   149k  13.7M
claude  claude-sonnet-5-5    111    224     353k   22.2M   89k    48k   3.4M
```