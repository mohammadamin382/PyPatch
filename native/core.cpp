#define PYPATCH_CORE_BUILD
#include "core.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace {

constexpr uint64_t FNV_OFFSET = 14695981039346656037ULL;
constexpr uint64_t FNV_PRIME  = 1099511628211ULL;

inline uint64_t fnv1a_sv(std::string_view sv) noexcept {
    uint64_t h = FNV_OFFSET;
    for (unsigned char c : sv) {
        h ^= c;
        h *= FNV_PRIME;
    }
    return h;
}

/* Advance one UTF-8 codepoint, returning byte length (1..4). */
inline size_t utf8_char_len(unsigned char lead, size_t remaining) noexcept {
    if (lead < 0x80) return 1;
    if ((lead & 0xE0) == 0xC0 && remaining >= 2) return 2;
    if ((lead & 0xF0) == 0xE0 && remaining >= 3) return 3;
    if ((lead & 0xF8) == 0xF0 && remaining >= 4) return 4;
    return 1;
}

inline bool is_ascii_alnum(unsigned char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

inline bool is_ident_start(unsigned char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c >= 0x80;
}

inline bool is_ident_cont(unsigned char c) noexcept {
    return is_ident_start(c) || (c >= '0' && c <= '9');
}

inline bool is_string_prefix_char(unsigned char c) noexcept {
    switch (c) {
        case 'r': case 'R':
        case 'u': case 'U':
        case 'b': case 'B':
        case 'f': case 'F':
            return true;
        default:
            return false;
    }
}

/*
 * Sorted compile-time lookup tables avoid heap allocations and thread-safe
 * static init guard locks (which would pull libwinpthread on MinGW).
 */
constexpr std::array<std::string_view, 23> CTRL_KEYWORDS = {
    "as", "assert", "break", "case", "continue", "del", "elif", "else",
    "except", "finally", "for", "from", "if", "import", "match", "pass",
    "raise", "return", "try", "while", "with", "yield", "yield"
};

constexpr std::array<std::string_view, 12> DECL_KEYWORDS = {
    "and", "async", "await", "class", "def", "global", "in", "is",
    "lambda", "nonlocal", "not", "or"
};

constexpr std::array<std::string_view, 3> LITERAL_KEYWORDS = {
    "False", "None", "True"
};

constexpr std::array<std::string_view, 108> BUILTIN_NAMES = {
    "ArithmeticError", "AssertionError", "AttributeError", "BaseException",
    "EOFError", "Ellipsis", "Exception", "FileExistsError", "FileNotFoundError",
    "ImportError", "IndexError", "KeyError", "KeyboardInterrupt", "LookupError",
    "MemoryError", "ModuleNotFoundError", "NameError", "NotImplemented",
    "NotImplementedError", "OSError", "OverflowError", "PermissionError",
    "RecursionError", "RuntimeError", "StopIteration", "SyntaxError",
    "SystemExit", "TimeoutError", "TypeError", "ValueError", "ZeroDivisionError",
    "__import__", "abs", "aiter", "all", "anext", "any", "ascii", "bin",
    "bool", "breakpoint", "bytearray", "bytes", "callable", "chr",
    "classmethod", "compile", "complex", "delattr", "dict", "dir", "divmod",
    "enumerate", "eval", "exec", "filter", "float", "format", "frozenset",
    "getattr", "globals", "hasattr", "hash", "help", "hex", "id", "input",
    "int", "isinstance", "issubclass", "iter", "len", "list", "locals", "map",
    "max", "memoryview", "min", "next", "object", "oct", "open", "ord", "pow",
    "print", "property", "range", "repr", "reversed", "round", "set",
    "setattr", "slice", "sorted", "staticmethod", "str", "sum", "super",
    "tuple", "type", "vars", "zip", "zip", "zip", "zip", "zip", "zip", "zip"
};

template <size_t N>
inline bool table_contains(const std::array<std::string_view, N>& tbl, std::string_view key) noexcept {
    return std::binary_search(tbl.begin(), tbl.end(), key);
}

bool is_pascal_type_hint(std::string_view sv) noexcept {
    if (sv.size() < 2) return false;
    unsigned char first = static_cast<unsigned char>(sv[0]);
    if (first < 'A' || first > 'Z') return false;
    for (size_t i = 1; i < sv.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(sv[i]);
        if (c >= 'a' && c <= 'z') return true;
    }
    return false;
}

/* --- FIPS 180-4 SHA-256 --- */

inline uint32_t rotr32(uint32_t x, uint32_t n) noexcept {
    return (x >> n) | (x << (32U - n));
}

void compute_sha256(const uint8_t* data, size_t len, uint8_t out[32]) noexcept {
    static constexpr uint32_t K[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
    };

    uint32_t h[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };

    auto compress = [&](const uint8_t block[64]) noexcept {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(block[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];

        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;

            hh = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }

        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    };

    size_t pos = 0;
    while (pos + 64 <= len) {
        compress(data + pos);
        pos += 64;
    }

    uint8_t tail[128];
    std::memset(tail, 0, sizeof(tail));
    size_t rem = len - pos;
    if (rem > 0 && data) {
        std::memcpy(tail, data + pos, rem);
    }
    tail[rem] = 0x80;
    size_t padded_len = (rem < 56) ? 64 : 128;
    uint64_t bit_len = static_cast<uint64_t>(len) * 8ULL;
    for (int i = 0; i < 8; ++i) {
        tail[padded_len - 1 - i] = static_cast<uint8_t>((bit_len >> (i * 8)) & 0xFFU);
    }
    compress(tail);
    if (padded_len == 128) {
        compress(tail + 64);
    }

    for (int i = 0; i < 8; ++i) {
        out[i * 4]     = static_cast<uint8_t>((h[i] >> 24) & 0xFFU);
        out[i * 4 + 1] = static_cast<uint8_t>((h[i] >> 16) & 0xFFU);
        out[i * 4 + 2] = static_cast<uint8_t>((h[i] >> 8) & 0xFFU);
        out[i * 4 + 3] = static_cast<uint8_t>(h[i] & 0xFFU);
    }
}

/* --- Line Splitting & Diff --- */

struct LineView {
    std::string_view text;
    uint64_t hash;
};

std::vector<LineView> split_lines_view(const char* data, size_t len) {
    std::vector<LineView> out;
    if (!data || len == 0) return out;
    out.reserve(len / 32 + 16);
    size_t start = 0;
    for (size_t i = 0; i < len; ++i) {
        if (data[i] == '\n') {
            size_t end = i;
            if (end > start && data[end - 1] == '\r') {
                --end;
            }
            std::string_view sv(data + start, end - start);
            out.push_back({sv, fnv1a_sv(sv)});
            start = i + 1;
        }
    }
    if (start < len) {
        size_t end = len;
        if (end > start && data[end - 1] == '\r') {
            --end;
        }
        std::string_view sv(data + start, end - start);
        out.push_back({sv, fnv1a_sv(sv)});
    }
    return out;
}

inline bool lines_equal(const LineView& a, const LineView& b) noexcept {
    return a.hash == b.hash && a.text.size() == b.text.size() &&
           (a.text.empty() || std::memcmp(a.text.data(), b.text.data(), a.text.size()) == 0);
}

struct RawStep {
    uint8_t op; /* 0 = equal, 1 = delete, 2 = insert */
};

std::vector<PyPatchDiffOp> collapse_steps(
    const std::vector<RawStep>& steps,
    uint32_t old_base,
    uint32_t new_base
) {
    std::vector<PyPatchDiffOp> ops;
    uint32_t oi = old_base;
    uint32_t ni = new_base;
    size_t idx = 0;
    const size_t total = steps.size();

    while (idx < total) {
        if (steps[idx].op == 0) {
            uint32_t s_o = oi, s_n = ni, cnt = 0;
            while (idx < total && steps[idx].op == 0) {
                ++oi; ++ni; ++cnt; ++idx;
            }
            ops.push_back({PYPATCH_DIFF_EQUAL, s_o, cnt, s_n, cnt});
        } else {
            uint32_t s_o = oi, s_n = ni;
            uint32_t del_cnt = 0, ins_cnt = 0;
            while (idx < total && steps[idx].op != 0) {
                if (steps[idx].op == 1) {
                    ++oi; ++del_cnt;
                } else {
                    ++ni; ++ins_cnt;
                }
                ++idx;
            }
            if (del_cnt > 0 && ins_cnt > 0) {
                ops.push_back({PYPATCH_DIFF_REPLACE, s_o, del_cnt, s_n, ins_cnt});
            } else if (del_cnt > 0) {
                ops.push_back({PYPATCH_DIFF_DELETE, s_o, del_cnt, s_n, 0});
            } else if (ins_cnt > 0) {
                ops.push_back({PYPATCH_DIFF_INSERT, s_o, 0, s_n, ins_cnt});
            }
        }
    }
    return ops;
}

std::vector<PyPatchDiffOp> myers_diff_core(
    const LineView* a, uint32_t n,
    const LineView* b, uint32_t m,
    uint32_t old_base, uint32_t new_base
) {
    if (n == 0 && m == 0) return {};
    if (n == 0) return {{PYPATCH_DIFF_INSERT, old_base, 0, new_base, m}};
    if (m == 0) return {{PYPATCH_DIFF_DELETE, old_base, n, new_base, 0}};

    const int N = static_cast<int>(n);
    const int M = static_cast<int>(m);
    const int max_d = std::min(N + M, 4096);
    const int offset = max_d;
    const size_t v_size = static_cast<size_t>(2 * max_d + 1);

    std::vector<int> v(v_size, 0);
    std::vector<std::vector<int>> trace;
    trace.reserve(64);

    int found_d = -1;
    for (int d = 0; d <= max_d; ++d) {
        trace.push_back(v);
        for (int k = -d; k <= d; k += 2) {
            int x;
            if (k == -d || (k != d && v[static_cast<size_t>(k - 1 + offset)] < v[static_cast<size_t>(k + 1 + offset)])) {
                x = v[static_cast<size_t>(k + 1 + offset)];
            } else {
                x = v[static_cast<size_t>(k - 1 + offset)] + 1;
            }
            int y = x - k;
            while (x < N && y < M && lines_equal(a[x], b[y])) {
                ++x;
                ++y;
            }
            v[static_cast<size_t>(k + offset)] = x;
            if (x >= N && y >= M) {
                found_d = d;
                break;
            }
        }
        if (found_d >= 0) break;
    }

    if (found_d < 0) {
        return {{PYPATCH_DIFF_REPLACE, old_base, n, new_base, m}};
    }

    std::vector<RawStep> rev_steps;
    rev_steps.reserve(static_cast<size_t>(N + M));
    int x = N;
    int y = M;
    for (int d = found_d; d > 0; --d) {
        const auto& prev_v = trace[static_cast<size_t>(d)];
        int k = x - y;
        int prev_k;
        if (k == -d || (k != d && prev_v[static_cast<size_t>(k - 1 + offset)] < prev_v[static_cast<size_t>(k + 1 + offset)])) {
            prev_k = k + 1;
        } else {
            prev_k = k - 1;
        }
        int prev_x = prev_v[static_cast<size_t>(prev_k + offset)];
        int prev_y = prev_x - prev_k;

        while (x > prev_x && y > prev_y) {
            rev_steps.push_back({0});
            --x; --y;
        }
        if (x == prev_x) {
            rev_steps.push_back({2});
            --y;
        } else {
            rev_steps.push_back({1});
            --x;
        }
    }
    while (x > 0 && y > 0) {
        rev_steps.push_back({0});
        --x; --y;
    }
    std::reverse(rev_steps.begin(), rev_steps.end());
    return collapse_steps(rev_steps, old_base, new_base);
}

inline size_t count_leading_ws(std::string_view sv) noexcept {
    size_t i = 0;
    while (i < sv.size() && (sv[i] == ' ' || sv[i] == '\t')) ++i;
    return i;
}

inline bool is_blank_line(std::string_view sv) noexcept {
    for (char c : sv) {
        if (c != ' ' && c != '\t' && c != '\r') return false;
    }
    return true;
}

inline std::string_view trim_view(std::string_view sv) noexcept {
    size_t s = 0;
    while (s < sv.size() && (sv[s] == ' ' || sv[s] == '\t' || sv[s] == '\r')) ++s;
    size_t e = sv.size();
    while (e > s && (sv[e - 1] == ' ' || sv[e - 1] == '\t' || sv[e - 1] == '\r')) --e;
    return sv.substr(s, e - s);
}

uint32_t levenshtein_similarity_1000(std::string_view a, std::string_view b) {
    if (a == b) return 1000;
    if (a.empty() || b.empty()) return 0;

    if (a.size() > 256) a = a.substr(0, 256);
    if (b.size() > 256) b = b.substr(0, 256);

    const size_t n = a.size();
    const size_t m = b.size();
    std::vector<uint32_t> prev(m + 1), curr(m + 1);
    for (size_t j = 0; j <= m; ++j) prev[j] = static_cast<uint32_t>(j);

    for (size_t i = 1; i <= n; ++i) {
        curr[0] = static_cast<uint32_t>(i);
        for (size_t j = 1; j <= m; ++j) {
            uint32_t cost = (a[i - 1] == b[j - 1]) ? 0U : 1U;
            uint32_t del_c = prev[j] + 1U;
            uint32_t ins_c = curr[j - 1] + 1U;
            uint32_t sub_c = prev[j - 1] + cost;
            curr[j] = std::min({del_c, ins_c, sub_c});
        }
        std::swap(prev, curr);
    }
    uint32_t max_len = static_cast<uint32_t>(std::max(n, m));
    uint32_t dist = prev[m];
    if (dist >= max_len) return 0;
    return static_cast<uint32_t>(((max_len - dist) * 1000ULL) / max_len);
}

} /* anonymous namespace */

extern "C" {

PYPATCH_API const char* pypatch_core_version(void) {
    return "0.0.1";
}

PYPATCH_API uint32_t pypatch_core_abi_version(void) {
    return 1U;
}

PYPATCH_API void pypatch_free(void* ptr) {
    std::free(ptr);
}

PYPATCH_API uint64_t pypatch_fnv1a_64(const char* data, size_t len) {
    if (!data || len == 0) return FNV_OFFSET;
    return fnv1a_sv(std::string_view(data, len));
}

PYPATCH_API void pypatch_sha256_hex(
    const char* data,
    size_t len,
    char* out_hex_65
) {
    if (!out_hex_65) return;
    static constexpr char HEX[] = "0123456789abcdef";
    uint8_t digest[32];
    compute_sha256(reinterpret_cast<const uint8_t*>(data), len, digest);
    for (int i = 0; i < 32; ++i) {
        out_hex_65[i * 2]     = HEX[(digest[i] >> 4) & 0x0FU];
        out_hex_65[i * 2 + 1] = HEX[digest[i] & 0x0FU];
    }
    out_hex_65[64] = '\0';
}

PYPATCH_API void pypatch_analyze_text(
    const char* data,
    size_t len,
    PyPatchTextStats* out_stats
) {
    if (!out_stats) return;
    std::memset(out_stats, 0, sizeof(PyPatchTextStats));
    if (!data || len == 0) return;

    size_t pos = 0;
    if (len >= 3 &&
        static_cast<unsigned char>(data[0]) == 0xEF &&
        static_cast<unsigned char>(data[1]) == 0xBB &&
        static_cast<unsigned char>(data[2]) == 0xBF) {
        out_stats->has_utf8_bom = 1;
        pos = 3;
    }

    if (len > pos && (data[len - 1] == '\n' || data[len - 1] == '\r')) {
        out_stats->trailing_newline = 1;
    }

    uint32_t cur_len = 0;
    bool in_indent = true;
    bool line_has_tab = false;
    bool line_has_space = false;
    bool line_has_content = false;

    auto finish_line = [&]() noexcept {
        ++out_stats->line_count;
        if (cur_len > out_stats->max_line_len) {
            out_stats->max_line_len = cur_len;
        }
        if (line_has_content) {
            if (line_has_tab && line_has_space) {
                ++out_stats->mixed_indent_lines;
            } else if (line_has_tab) {
                ++out_stats->tab_indent_lines;
            } else if (line_has_space) {
                ++out_stats->space_indent_lines;
            }
        }
        cur_len = 0;
        in_indent = true;
        line_has_tab = false;
        line_has_space = false;
        line_has_content = false;
    };

    for (size_t i = pos; i < len; ) {
        unsigned char uc = static_cast<unsigned char>(data[i]);
        if (uc == '\r') {
            if (i + 1 < len && data[i + 1] == '\n') {
                ++out_stats->crlf_count;
                i += 2;
            } else {
                ++out_stats->cr_count;
                ++i;
            }
            finish_line();
        } else if (uc == '\n') {
            ++out_stats->lf_count;
            ++i;
            finish_line();
        } else {
            size_t step = utf8_char_len(uc, len - i);
            ++cur_len;
            if (in_indent) {
                if (uc == ' ') line_has_space = true;
                else if (uc == '\t') line_has_tab = true;
                else {
                    in_indent = false;
                    line_has_content = true;
                }
            }
            i += step;
        }
    }

    if (cur_len > 0 || (len > pos && out_stats->line_count == 0)) {
        finish_line();
    }
}

PYPATCH_API PyPatchToken* pypatch_lex_python(
    const char* src,
    size_t len,
    size_t* out_count
) {
    if (!out_count) return nullptr;
    *out_count = 0;
    if (!src || len == 0) return nullptr;

    std::vector<PyPatchToken> tokens;
    tokens.reserve(len / 4 + 32);

    size_t i = 0;
    uint32_t line = 1;
    uint32_t col = 0;
    uint8_t expect_name_kind = 0; /* 1 = func_def, 2 = class_def */
    bool line_has_code = false;

    auto emit = [&](uint32_t kind, uint32_t ln, uint32_t c0, uint32_t c1) {
        if (c1 > c0) {
            tokens.push_back({kind, ln, c0, c1});
        }
    };

    while (i < len) {
        unsigned char c = static_cast<unsigned char>(src[i]);

        if (c == '\n') {
            ++i;
            ++line;
            col = 0;
            expect_name_kind = 0;
            line_has_code = false;
            continue;
        }
        if (c == '\r') {
            ++i;
            continue;
        }
        if (c == ' ' || c == '\t') {
            ++i;
            ++col;
            continue;
        }

        /* Comment */
        if (c == '#') {
            uint32_t start_col = col;
            while (i < len && src[i] != '\n' && src[i] != '\r') {
                size_t step = utf8_char_len(static_cast<unsigned char>(src[i]), len - i);
                i += step;
                ++col;
            }
            emit(PYPATCH_TOK_COMMENT, line, start_col, col);
            continue;
        }

        /* Decorator (only at start of statement line) */
        if (c == '@' && !line_has_code) {
            size_t j = i + 1;
            if (j < len && is_ident_start(static_cast<unsigned char>(src[j]))) {
                uint32_t start_col = col;
                ++i; ++col;
                while (i < len) {
                    unsigned char ch = static_cast<unsigned char>(src[i]);
                    if (is_ident_cont(ch) || ch == '.') {
                        size_t step = utf8_char_len(ch, len - i);
                        i += step;
                        ++col;
                    } else {
                        break;
                    }
                }
                emit(PYPATCH_TOK_DECORATOR, line, start_col, col);
                expect_name_kind = 0;
                line_has_code = true;
                continue;
            }
        }

        /* String literal (with optional 1-2 char prefix) */
        size_t str_prefix_len = 0;
        if (c == '\'' || c == '"') {
            str_prefix_len = 0;
        } else if (is_string_prefix_char(c)) {
            if (i + 1 < len && (src[i + 1] == '\'' || src[i + 1] == '"')) {
                str_prefix_len = 1;
            } else if (i + 2 < len &&
                       is_string_prefix_char(static_cast<unsigned char>(src[i + 1])) &&
                       (src[i + 2] == '\'' || src[i + 2] == '"')) {
                str_prefix_len = 2;
            }
        }

        if (c == '\'' || c == '"' || str_prefix_len > 0) {
            line_has_code = true;
            uint32_t seg_start_col = col;
            i += str_prefix_len;
            col += static_cast<uint32_t>(str_prefix_len);

            char quote = src[i];
            bool triple = (i + 2 < len && src[i + 1] == quote && src[i + 2] == quote);
            if (triple) {
                i += 3;
                col += 3;
            } else {
                i += 1;
                col += 1;
            }

            while (i < len) {
                unsigned char sc = static_cast<unsigned char>(src[i]);
                if (sc == '\\' && i + 1 < len) {
                    if (src[i + 1] == '\n') {
                        ++i; ++col;
                        emit(PYPATCH_TOK_STRING, line, seg_start_col, col);
                        ++i; ++line; col = 0;
                        seg_start_col = 0;
                        continue;
                    }
                    if (src[i + 1] == '\r' && i + 2 < len && src[i + 2] == '\n') {
                        ++i; ++col;
                        emit(PYPATCH_TOK_STRING, line, seg_start_col, col);
                        i += 2; ++line; col = 0;
                        seg_start_col = 0;
                        continue;
                    }
                    size_t next_step = utf8_char_len(static_cast<unsigned char>(src[i + 1]), len - (i + 1));
                    i += 1 + next_step;
                    col += 2;
                    continue;
                }
                if (sc == '\n') {
                    emit(PYPATCH_TOK_STRING, line, seg_start_col, col);
                    ++i;
                    ++line;
                    col = 0;
                    seg_start_col = 0;
                    if (!triple) {
                        line_has_code = false;
                        break;
                    }
                    continue;
                }
                if (sc == '\r') {
                    ++i;
                    continue;
                }
                if (triple && sc == static_cast<unsigned char>(quote) &&
                    i + 2 < len && src[i + 1] == quote && src[i + 2] == quote) {
                    i += 3;
                    col += 3;
                    emit(PYPATCH_TOK_STRING, line, seg_start_col, col);
                    break;
                }
                if (!triple && sc == static_cast<unsigned char>(quote)) {
                    ++i;
                    ++col;
                    emit(PYPATCH_TOK_STRING, line, seg_start_col, col);
                    break;
                }
                size_t step = utf8_char_len(sc, len - i);
                i += step;
                ++col;
            }
            if (i >= len && col > seg_start_col) {
                emit(PYPATCH_TOK_STRING, line, seg_start_col, col);
            }
            expect_name_kind = 0;
            continue;
        }

        /* Numeric literal */
        if ((c >= '0' && c <= '9') ||
            (c == '.' && i + 1 < len && src[i + 1] >= '0' && src[i + 1] <= '9')) {
            line_has_code = true;
            uint32_t start_col = col;
            ++i; ++col;
            while (i < len) {
                unsigned char nc = static_cast<unsigned char>(src[i]);
                if (is_ascii_alnum(nc) || nc == '_' || nc == '.') {
                    ++i; ++col;
                } else if ((nc == '+' || nc == '-') && i > 0 &&
                           (src[i - 1] == 'e' || src[i - 1] == 'E')) {
                    ++i; ++col;
                } else {
                    break;
                }
            }
            emit(PYPATCH_TOK_NUMBER, line, start_col, col);
            expect_name_kind = 0;
            continue;
        }

        /* Identifier / keyword */
        if (is_ident_start(c)) {
            line_has_code = true;
            size_t start_byte = i;
            uint32_t start_col = col;
            while (i < len && is_ident_cont(static_cast<unsigned char>(src[i]))) {
                size_t step = utf8_char_len(static_cast<unsigned char>(src[i]), len - i);
                i += step;
                ++col;
            }
            std::string_view word(src + start_byte, i - start_byte);

            uint32_t kind = PYPATCH_TOK_DEFAULT;
            if (expect_name_kind == 1) {
                kind = PYPATCH_TOK_FUNC_DEF;
                expect_name_kind = 0;
            } else if (expect_name_kind == 2) {
                kind = PYPATCH_TOK_CLASS_DEF;
                expect_name_kind = 0;
            } else if (table_contains(CTRL_KEYWORDS, word)) {
                kind = PYPATCH_TOK_KEYWORD_CTRL;
            } else if (table_contains(DECL_KEYWORDS, word)) {
                kind = PYPATCH_TOK_KEYWORD_DECL;
                if (word == "def") expect_name_kind = 1;
                else if (word == "class") expect_name_kind = 2;
            } else if (table_contains(LITERAL_KEYWORDS, word)) {
                kind = PYPATCH_TOK_LITERAL;
            } else if (word == "self" || word == "cls") {
                kind = PYPATCH_TOK_SELF;
            } else if (table_contains(BUILTIN_NAMES, word)) {
                kind = PYPATCH_TOK_BUILTIN;
            } else if (word.size() >= 4 && word[0] == '_' && word[1] == '_' &&
                       word[word.size() - 1] == '_' && word[word.size() - 2] == '_') {
                kind = PYPATCH_TOK_DUNDER;
            } else {
                size_t k = i;
                while (k < len && (src[k] == ' ' || src[k] == '\t')) ++k;
                if (k < len && src[k] == '(') {
                    kind = is_pascal_type_hint(word) ? PYPATCH_TOK_TYPE_HINT : PYPATCH_TOK_CALL;
                } else if (is_pascal_type_hint(word)) {
                    kind = PYPATCH_TOK_TYPE_HINT;
                }
            }

            if (kind != PYPATCH_TOK_DEFAULT) {
                emit(kind, line, start_col, col);
            }
            continue;
        }

        /* Operators & punctuation */
        if (std::strchr("+-*/%=<>!&|^~:?@", static_cast<char>(c)) != nullptr) {
            line_has_code = true;
            uint32_t start_col = col;
            ++i; ++col;
            if (i < len && std::strchr("=<>*/", src[i]) != nullptr) {
                ++i; ++col;
            }
            emit(PYPATCH_TOK_OPERATOR, line, start_col, col);
            expect_name_kind = 0;
            continue;
        }

        line_has_code = true;
        size_t step = utf8_char_len(c, len - i);
        i += step;
        ++col;
        expect_name_kind = 0;
    }

    if (tokens.empty()) return nullptr;

    PyPatchToken* buf = static_cast<PyPatchToken*>(
        std::malloc(tokens.size() * sizeof(PyPatchToken))
    );
    if (!buf) return nullptr;
    std::memcpy(buf, tokens.data(), tokens.size() * sizeof(PyPatchToken));
    *out_count = tokens.size();
    return buf;
}

PYPATCH_API PyPatchDiffOp* pypatch_diff_lines(
    const char* old_src,
    size_t old_len,
    const char* new_src,
    size_t new_len,
    size_t* out_count
) {
    if (!out_count) return nullptr;
    *out_count = 0;

    auto old_lines = split_lines_view(old_src ? old_src : "", old_len);
    auto new_lines = split_lines_view(new_src ? new_src : "", new_len);

    const uint32_t n = static_cast<uint32_t>(old_lines.size());
    const uint32_t m = static_cast<uint32_t>(new_lines.size());

    uint32_t prefix = 0;
    while (prefix < n && prefix < m && lines_equal(old_lines[prefix], new_lines[prefix])) {
        ++prefix;
    }

    uint32_t suffix = 0;
    while (suffix < (n - prefix) && suffix < (m - prefix) &&
           lines_equal(old_lines[n - 1 - suffix], new_lines[m - 1 - suffix])) {
        ++suffix;
    }

    std::vector<PyPatchDiffOp> result;
    if (prefix > 0) {
        result.push_back({PYPATCH_DIFF_EQUAL, 0, prefix, 0, prefix});
    }

    uint32_t mid_n = n - prefix - suffix;
    uint32_t mid_m = m - prefix - suffix;
    if (mid_n > 0 || mid_m > 0) {
        auto mid_ops = myers_diff_core(
            mid_n > 0 ? old_lines.data() + prefix : nullptr, mid_n,
            mid_m > 0 ? new_lines.data() + prefix : nullptr, mid_m,
            prefix, prefix
        );
        result.insert(result.end(), mid_ops.begin(), mid_ops.end());
    }

    if (suffix > 0) {
        result.push_back({PYPATCH_DIFF_EQUAL, n - suffix, suffix, m - suffix, suffix});
    }

    if (result.empty()) return nullptr;

    PyPatchDiffOp* buf = static_cast<PyPatchDiffOp*>(
        std::malloc(result.size() * sizeof(PyPatchDiffOp))
    );
    if (!buf) return nullptr;
    std::memcpy(buf, result.data(), result.size() * sizeof(PyPatchDiffOp));
    *out_count = result.size();
    return buf;
}

PYPATCH_API PyPatchMatch* pypatch_find_snippet(
    const char* haystack,
    size_t haystack_len,
    const char* needle,
    size_t needle_len,
    int mode,
    size_t max_fuzzy,
    size_t* out_count,
    int* out_is_exact
) {
    if (!out_count || !out_is_exact) return nullptr;
    *out_count = 0;
    *out_is_exact = 0;
    if (!haystack || !needle || needle_len == 0) return nullptr;

    auto hay = split_lines_view(haystack, haystack_len);
    auto ndl = split_lines_view(needle, needle_len);
    if (hay.empty() || ndl.empty() || ndl.size() > hay.size()) return nullptr;

    std::vector<PyPatchMatch> matches;

    if (mode == 0) {
        const size_t limit = hay.size() - ndl.size();
        for (size_t i = 0; i <= limit; ++i) {
            bool ok = true;
            for (size_t j = 0; j < ndl.size(); ++j) {
                if (!lines_equal(hay[i + j], ndl[j])) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                uint32_t indent = static_cast<uint32_t>(count_leading_ws(hay[i].text));
                matches.push_back({
                    static_cast<uint32_t>(i + 1),
                    static_cast<uint32_t>(i + ndl.size()),
                    indent,
                    1000U
                });
            }
        }
    } else {
        size_t min_ndl_indent = SIZE_MAX;
        for (const auto& lv : ndl) {
            if (!is_blank_line(lv.text)) {
                min_ndl_indent = std::min(min_ndl_indent, count_leading_ws(lv.text));
            }
        }
        if (min_ndl_indent == SIZE_MAX) min_ndl_indent = 0;

        std::vector<std::string_view> norm_ndl;
        norm_ndl.reserve(ndl.size());
        size_t first_non_blank = SIZE_MAX;
        for (size_t j = 0; j < ndl.size(); ++j) {
            if (is_blank_line(ndl[j].text)) {
                norm_ndl.push_back(std::string_view());
            } else {
                if (first_non_blank == SIZE_MAX) first_non_blank = j;
                norm_ndl.push_back(ndl[j].text.substr(min_ndl_indent));
            }
        }

        const size_t ndl_anchor_rel =
            (first_non_blank != SIZE_MAX) ? count_leading_ws(norm_ndl[first_non_blank]) : 0;

        const size_t limit = hay.size() - ndl.size();
        for (size_t i = 0; i <= limit; ++i) {
            size_t base_indent = 0;
            bool indent_locked = false;
            bool ok = true;

            if (first_non_blank != SIZE_MAX) {
                const auto& h_anchor = hay[i + first_non_blank].text;
                if (is_blank_line(h_anchor)) continue;
                size_t h_ws = count_leading_ws(h_anchor);
                if (h_ws < ndl_anchor_rel) continue;
                base_indent = h_ws - ndl_anchor_rel;
                if (h_anchor.substr(base_indent) != norm_ndl[first_non_blank]) continue;
                indent_locked = true;
            }

            for (size_t j = 0; j < ndl.size(); ++j) {
                const auto& h_line = hay[i + j].text;
                if (norm_ndl[j].empty()) {
                    if (!is_blank_line(h_line)) {
                        ok = false;
                        break;
                    }
                } else {
                    if (is_blank_line(h_line)) {
                        ok = false;
                        break;
                    }
                    if (!indent_locked) {
                        base_indent = count_leading_ws(h_line);
                        indent_locked = true;
                    }
                    if (h_line.size() < base_indent) {
                        ok = false;
                        break;
                    }
                    for (size_t w = 0; w < base_indent; ++w) {
                        if (h_line[w] != ' ' && h_line[w] != '\t') {
                            ok = false;
                            break;
                        }
                    }
                    if (!ok) break;
                    if (h_line.substr(base_indent) != norm_ndl[j]) {
                        ok = false;
                        break;
                    }
                }
            }

            if (ok) {
                matches.push_back({
                    static_cast<uint32_t>(i + 1),
                    static_cast<uint32_t>(i + ndl.size()),
                    static_cast<uint32_t>(base_indent),
                    1000U
                });
            }
        }
    }

    if (!matches.empty()) {
        *out_is_exact = 1;
        PyPatchMatch* buf = static_cast<PyPatchMatch*>(
            std::malloc(matches.size() * sizeof(PyPatchMatch))
        );
        if (!buf) return nullptr;
        std::memcpy(buf, matches.data(), matches.size() * sizeof(PyPatchMatch));
        *out_count = matches.size();
        return buf;
    }

    if (max_fuzzy == 0) return nullptr;

    std::vector<std::string_view> trim_ndl;
    trim_ndl.reserve(ndl.size());
    for (const auto& lv : ndl) trim_ndl.push_back(trim_view(lv.text));

    std::vector<std::string_view> trim_hay;
    trim_hay.reserve(hay.size());
    for (const auto& lv : hay) trim_hay.push_back(trim_view(lv.text));

    std::vector<PyPatchMatch> candidates;
    const size_t limit = hay.size() - ndl.size();
    candidates.reserve(std::min<size_t>(limit + 1, 256));

    for (size_t i = 0; i <= limit; ++i) {
        uint64_t score_sum = 0;
        for (size_t j = 0; j < ndl.size(); ++j) {
            if (trim_hay[i + j].empty() && trim_ndl[j].empty()) {
                score_sum += 1000;
            } else {
                score_sum += levenshtein_similarity_1000(trim_hay[i + j], trim_ndl[j]);
            }
        }
        uint32_t avg_score = static_cast<uint32_t>(score_sum / ndl.size());
        if (avg_score >= 450) {
            candidates.push_back({
                static_cast<uint32_t>(i + 1),
                static_cast<uint32_t>(i + ndl.size()),
                static_cast<uint32_t>(count_leading_ws(hay[i].text)),
                avg_score
            });
        }
    }

    if (candidates.empty()) return nullptr;

    std::sort(candidates.begin(), candidates.end(), [](const PyPatchMatch& x, const PyPatchMatch& y) {
        if (x.score != y.score) return x.score > y.score;
        return x.start_line < y.start_line;
    });

    std::vector<PyPatchMatch> filtered;
    for (const auto& c : candidates) {
        bool overlaps = false;
        for (const auto& k : filtered) {
            if (!(c.end_line < k.start_line || c.start_line > k.end_line)) {
                overlaps = true;
                break;
            }
        }
        if (!overlaps) {
            filtered.push_back(c);
            if (filtered.size() >= max_fuzzy) break;
        }
    }

    if (filtered.empty()) return nullptr;

    PyPatchMatch* buf = static_cast<PyPatchMatch*>(
        std::malloc(filtered.size() * sizeof(PyPatchMatch))
    );
    if (!buf) return nullptr;
    std::memcpy(buf, filtered.data(), filtered.size() * sizeof(PyPatchMatch));
    *out_count = filtered.size();
    return buf;
}

} /* extern "C" */
