#pragma once

namespace shgrep {
#if defined(_WIN32)
int run_cli(int argc, wchar_t** argv);
#else
int run_cli(int argc, char** argv);
#endif
}
