#ifndef PYPATCH_CORE_H
#define PYPATCH_CORE_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) || defined(__CYGWIN__)
  #ifdef PYPATCH_CORE_BUILD
    #define PYPATCH_API __declspec(dllexport)
  #else
    #define PYPATCH_API __declspec(dllimport)
  #endif
#else
  #define PYPATCH_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Token kinds produced by the native Python 3 syntax lexer. */
enum PyPatchTokenKind {
    PYPATCH_TOK_DEFAULT      = 0,
    PYPATCH_TOK_KEYWORD_CTRL = 1,
    PYPATCH_TOK_KEYWORD_DECL = 2,
    PYPATCH_TOK_LITERAL      = 3,
    PYPATCH_TOK_STRING       = 4,
    PYPATCH_TOK_COMMENT      = 5,
    PYPATCH_TOK_NUMBER       = 6,
    PYPATCH_TOK_DECORATOR    = 7,
    PYPATCH_TOK_FUNC_DEF     = 8,
    PYPATCH_TOK_CLASS_DEF    = 9,
    PYPATCH_TOK_BUILTIN      = 10,
    PYPATCH_TOK_SELF         = 11,
    PYPATCH_TOK_DUNDER       = 12,
    PYPATCH_TOK_CALL         = 13,
    PYPATCH_TOK_OPERATOR     = 14,
    PYPATCH_TOK_TYPE_HINT    = 15
};

/* Diff operation kinds produced by the Myers diff engine. */
enum PyPatchDiffKind {
    PYPATCH_DIFF_EQUAL   = 0,
    PYPATCH_DIFF_DELETE  = 1,
    PYPATCH_DIFF_INSERT  = 2,
    PYPATCH_DIFF_REPLACE = 3
};

typedef struct {
    uint32_t kind;
    uint32_t line;       /* 1-based line number */
    uint32_t col_start;  /* 0-based Unicode codepoint column */
    uint32_t col_end;    /* 0-based exclusive Unicode codepoint column */
} PyPatchToken;

typedef struct {
    uint32_t kind;
    uint32_t old_start;  /* 0-based line index */
    uint32_t old_count;
    uint32_t new_start;  /* 0-based line index */
    uint32_t new_count;
} PyPatchDiffOp;

typedef struct {
    uint32_t start_line; /* 1-based inclusive */
    uint32_t end_line;   /* 1-based inclusive */
    uint32_t indent;     /* Leading whitespace char count */
    uint32_t score;      /* 1000 = exact/indent match, 0..999 = fuzzy similarity */
} PyPatchMatch;

typedef struct {
    uint32_t line_count;
    uint32_t crlf_count;
    uint32_t lf_count;
    uint32_t cr_count;
    uint32_t max_line_len;
    uint32_t has_utf8_bom;
    uint32_t trailing_newline;
    uint32_t tab_indent_lines;
    uint32_t space_indent_lines;
    uint32_t mixed_indent_lines;
} PyPatchTextStats;

PYPATCH_API const char* pypatch_core_version(void);
PYPATCH_API uint32_t    pypatch_core_abi_version(void);
PYPATCH_API void        pypatch_free(void* ptr);
PYPATCH_API uint64_t    pypatch_fnv1a_64(const char* data, size_t len);

/* Compute lowercase hex SHA-256 digest into caller-provided buffer (min 65 bytes). */
PYPATCH_API void pypatch_sha256_hex(
    const char* data,
    size_t len,
    char* out_hex_65
);

/* Single-pass structural text analyzer (EOL, BOM, indentation, line stats). */
PYPATCH_API void pypatch_analyze_text(
    const char* data,
    size_t len,
    PyPatchTextStats* out_stats
);

/* Tokenize UTF-8 Python source into per-line codepoint token spans. */
PYPATCH_API PyPatchToken* pypatch_lex_python(
    const char* src,
    size_t len,
    size_t* out_count
);

/* Compute shortest edit script between two UTF-8 documents (line-based Myers). */
PYPATCH_API PyPatchDiffOp* pypatch_diff_lines(
    const char* old_src,
    size_t old_len,
    const char* new_src,
    size_t new_len,
    size_t* out_count
);

/*
 * Find exact or indent-normalized multi-line snippet matches.
 * mode: 0 = exact line match, 1 = indent-normalized match.
 * If exact/indent matches exist, returns them with score = 1000.
 * If none exist and max_fuzzy > 0, returns up to max_fuzzy closest line windows
 * ranked by descending similarity score (0..999).
 */
PYPATCH_API PyPatchMatch* pypatch_find_snippet(
    const char* haystack,
    size_t haystack_len,
    const char* needle,
    size_t needle_len,
    int mode,
    size_t max_fuzzy,
    size_t* out_count,
    int* out_is_exact
);

#ifdef __cplusplus
}
#endif

#endif /* PYPATCH_CORE_H */
