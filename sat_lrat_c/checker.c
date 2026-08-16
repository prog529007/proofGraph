/*
 * Copyright (c) 2026 ProofGraph contributors
 * SPDX-License-Identifier: MIT
 *
 * Clean-room C11 conformance replay for dense-full-lrat-text-v1.
 *
 * This executable is deliberately outside the ProofGraph artifact, policy,
 * and receipt layers.  Exit 0 means only that these exact input bytes conform
 * to this small, in-memory LRAT profile.  It does not create a certificate,
 * an UNSAT artifact, or negative-evidence authority.
 */

#define _GNU_SOURCE 1

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

#define PROFILE_NAME "dense-full-lrat-text-v1"

#define MAX_FORMULA_BYTES ((size_t)16U * 1024U * 1024U)
#define MAX_FORMULA_LINE_BYTES ((size_t)1024U * 1024U)
#define MAX_VARIABLES UINT32_C(1000000)
#define MAX_INITIAL_CLAUSES UINT32_C(1000000)
#define MAX_INITIAL_LITERALS UINT64_C(4000000)
#define MAX_INITIAL_CLAUSE_WIDTH UINT32_C(100000)

#define MAX_PROOF_BYTES ((size_t)16U * 1024U * 1024U)
#define MAX_PROOF_LINE_BYTES ((size_t)2U * 1024U * 1024U)
#define MAX_ACTIONS UINT32_C(1000000)
#define MAX_ADDITIONS UINT32_C(1000000)
#define MAX_DELETIONS UINT32_C(1000000)
#define MAX_TOKENS UINT64_C(16000000)
#define MAX_CLAUSE_ID UINT32_C(2000000)
#define MAX_LIVE_CLAUSES UINT32_C(2000000)
#define MAX_LEARNED_LITERALS UINT64_C(4000000)
#define MAX_HINTS UINT64_C(16000000)
#define MAX_DELETION_IDS UINT64_C(8000000)
#define MAX_REPLAY_LITERAL_VISITS UINT64_C(67108864)

enum result_kind {
    RESULT_OK = 0,
    RESULT_WIRE,
    RESULT_SEMANTIC,
    RESULT_RESOURCE,
    RESULT_INPUT,
    RESULT_USAGE,
    RESULT_INTERNAL
};

struct context {
    enum result_kind result;
};

static bool fail(struct context *ctx, enum result_kind result)
{
    if (ctx->result == RESULT_OK) {
        ctx->result = result;
    }
    return false;
}

static bool checked_multiply(size_t left, size_t right, size_t *out)
{
    if (left != 0U && right > SIZE_MAX / left) {
        return false;
    }
    *out = left * right;
    return true;
}

static void *bounded_calloc(
    struct context *ctx, size_t count, size_t width)
{
    size_t bytes = 0U;
    void *memory = NULL;

    if (!checked_multiply(count, width, &bytes)) {
        (void)fail(ctx, RESULT_RESOURCE);
        return NULL;
    }
    if (bytes == 0U) {
        return NULL;
    }
    memory = calloc(count, width);
    if (memory == NULL) {
        (void)fail(ctx, RESULT_RESOURCE);
    }
    return memory;
}

static void *bounded_reallocarray(
    struct context *ctx, void *old, size_t count, size_t width)
{
    size_t bytes = 0U;
    void *memory = NULL;

    if (!checked_multiply(count, width, &bytes) || bytes == 0U) {
        (void)fail(ctx, RESULT_RESOURCE);
        return NULL;
    }
    memory = realloc(old, bytes);
    if (memory == NULL) {
        (void)fail(ctx, RESULT_RESOURCE);
    }
    return memory;
}

/* Small independent SHA-256 implementation, used only to bind result facts
 * to the exact buffers replayed by this process. */
struct sha256 {
    uint32_t state[8];
    uint64_t bit_count;
    uint8_t block[64];
    size_t block_used;
};

static uint32_t rotate_right(uint32_t value, unsigned int shift)
{
    return (value >> shift) | (value << (32U - shift));
}

static uint32_t load_be32(const uint8_t *bytes)
{
    return ((uint32_t)bytes[0] << 24U) |
           ((uint32_t)bytes[1] << 16U) |
           ((uint32_t)bytes[2] << 8U) |
           (uint32_t)bytes[3];
}

static void store_be32(uint8_t *bytes, uint32_t value)
{
    bytes[0] = (uint8_t)(value >> 24U);
    bytes[1] = (uint8_t)(value >> 16U);
    bytes[2] = (uint8_t)(value >> 8U);
    bytes[3] = (uint8_t)value;
}

static void sha256_compress(struct sha256 *sha, const uint8_t block[64])
{
    static const uint32_t constants[64] = {
        UINT32_C(0x428a2f98), UINT32_C(0x71374491),
        UINT32_C(0xb5c0fbcf), UINT32_C(0xe9b5dba5),
        UINT32_C(0x3956c25b), UINT32_C(0x59f111f1),
        UINT32_C(0x923f82a4), UINT32_C(0xab1c5ed5),
        UINT32_C(0xd807aa98), UINT32_C(0x12835b01),
        UINT32_C(0x243185be), UINT32_C(0x550c7dc3),
        UINT32_C(0x72be5d74), UINT32_C(0x80deb1fe),
        UINT32_C(0x9bdc06a7), UINT32_C(0xc19bf174),
        UINT32_C(0xe49b69c1), UINT32_C(0xefbe4786),
        UINT32_C(0x0fc19dc6), UINT32_C(0x240ca1cc),
        UINT32_C(0x2de92c6f), UINT32_C(0x4a7484aa),
        UINT32_C(0x5cb0a9dc), UINT32_C(0x76f988da),
        UINT32_C(0x983e5152), UINT32_C(0xa831c66d),
        UINT32_C(0xb00327c8), UINT32_C(0xbf597fc7),
        UINT32_C(0xc6e00bf3), UINT32_C(0xd5a79147),
        UINT32_C(0x06ca6351), UINT32_C(0x14292967),
        UINT32_C(0x27b70a85), UINT32_C(0x2e1b2138),
        UINT32_C(0x4d2c6dfc), UINT32_C(0x53380d13),
        UINT32_C(0x650a7354), UINT32_C(0x766a0abb),
        UINT32_C(0x81c2c92e), UINT32_C(0x92722c85),
        UINT32_C(0xa2bfe8a1), UINT32_C(0xa81a664b),
        UINT32_C(0xc24b8b70), UINT32_C(0xc76c51a3),
        UINT32_C(0xd192e819), UINT32_C(0xd6990624),
        UINT32_C(0xf40e3585), UINT32_C(0x106aa070),
        UINT32_C(0x19a4c116), UINT32_C(0x1e376c08),
        UINT32_C(0x2748774c), UINT32_C(0x34b0bcb5),
        UINT32_C(0x391c0cb3), UINT32_C(0x4ed8aa4a),
        UINT32_C(0x5b9cca4f), UINT32_C(0x682e6ff3),
        UINT32_C(0x748f82ee), UINT32_C(0x78a5636f),
        UINT32_C(0x84c87814), UINT32_C(0x8cc70208),
        UINT32_C(0x90befffa), UINT32_C(0xa4506ceb),
        UINT32_C(0xbef9a3f7), UINT32_C(0xc67178f2)
    };
    uint32_t words[64];
    uint32_t a = 0U;
    uint32_t b = 0U;
    uint32_t c = 0U;
    uint32_t d = 0U;
    uint32_t e = 0U;
    uint32_t f = 0U;
    uint32_t g = 0U;
    uint32_t h = 0U;
    size_t index = 0U;

    for (index = 0U; index < 16U; ++index) {
        words[index] = load_be32(block + index * 4U);
    }
    for (index = 16U; index < 64U; ++index) {
        uint32_t left = words[index - 15U];
        uint32_t right = words[index - 2U];
        uint32_t small0 = rotate_right(left, 7U) ^
                          rotate_right(left, 18U) ^ (left >> 3U);
        uint32_t small1 = rotate_right(right, 17U) ^
                          rotate_right(right, 19U) ^ (right >> 10U);
        words[index] = words[index - 16U] + small0 +
                       words[index - 7U] + small1;
    }

    a = sha->state[0];
    b = sha->state[1];
    c = sha->state[2];
    d = sha->state[3];
    e = sha->state[4];
    f = sha->state[5];
    g = sha->state[6];
    h = sha->state[7];
    for (index = 0U; index < 64U; ++index) {
        uint32_t big1 = rotate_right(e, 6U) ^ rotate_right(e, 11U) ^
                        rotate_right(e, 25U);
        uint32_t choice = (e & f) ^ ((~e) & g);
        uint32_t temporary1 = h + big1 + choice + constants[index] +
                              words[index];
        uint32_t big0 = rotate_right(a, 2U) ^ rotate_right(a, 13U) ^
                        rotate_right(a, 22U);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temporary2 = big0 + majority;
        h = g;
        g = f;
        f = e;
        e = d + temporary1;
        d = c;
        c = b;
        b = a;
        a = temporary1 + temporary2;
    }
    sha->state[0] += a;
    sha->state[1] += b;
    sha->state[2] += c;
    sha->state[3] += d;
    sha->state[4] += e;
    sha->state[5] += f;
    sha->state[6] += g;
    sha->state[7] += h;
}

static void sha256_init(struct sha256 *sha)
{
    sha->state[0] = UINT32_C(0x6a09e667);
    sha->state[1] = UINT32_C(0xbb67ae85);
    sha->state[2] = UINT32_C(0x3c6ef372);
    sha->state[3] = UINT32_C(0xa54ff53a);
    sha->state[4] = UINT32_C(0x510e527f);
    sha->state[5] = UINT32_C(0x9b05688c);
    sha->state[6] = UINT32_C(0x1f83d9ab);
    sha->state[7] = UINT32_C(0x5be0cd19);
    sha->bit_count = UINT64_C(0);
    sha->block_used = 0U;
}

static void sha256_update(struct sha256 *sha, const uint8_t *data, size_t size)
{
    size_t offset = 0U;

    sha->bit_count += (uint64_t)size * UINT64_C(8);
    while (offset < size) {
        size_t available = 64U - sha->block_used;
        size_t remaining = size - offset;
        size_t take = remaining < available ? remaining : available;
        (void)memcpy(sha->block + sha->block_used, data + offset, take);
        sha->block_used += take;
        offset += take;
        if (sha->block_used == 64U) {
            sha256_compress(sha, sha->block);
            sha->block_used = 0U;
        }
    }
}

static void sha256_finish(struct sha256 *sha, uint8_t digest[32])
{
    size_t index = 0U;

    sha->block[sha->block_used++] = UINT8_C(0x80);
    if (sha->block_used > 56U) {
        (void)memset(sha->block + sha->block_used, 0, 64U - sha->block_used);
        sha256_compress(sha, sha->block);
        sha->block_used = 0U;
    }
    (void)memset(sha->block + sha->block_used, 0, 56U - sha->block_used);
    for (index = 0U; index < 8U; ++index) {
        sha->block[63U - index] =
            (uint8_t)(sha->bit_count >> (unsigned int)(index * 8U));
    }
    sha256_compress(sha, sha->block);
    for (index = 0U; index < 8U; ++index) {
        store_be32(digest + index * 4U, sha->state[index]);
    }
}

static void digest_hex(const uint8_t digest[32], char output[65])
{
    static const char digits[] = "0123456789abcdef";
    size_t index = 0U;

    for (index = 0U; index < 32U; ++index) {
        output[index * 2U] = digits[digest[index] >> 4U];
        output[index * 2U + 1U] = digits[digest[index] & UINT8_C(0x0f)];
    }
    output[64] = '\0';
}

struct blob {
    uint8_t *data;
    size_t size;
    uint64_t line_count;
    uint8_t digest[32];
};

static void blob_destroy(struct blob *blob)
{
    free(blob->data);
    blob->data = NULL;
    blob->size = 0U;
    blob->line_count = UINT64_C(0);
}

static bool read_regular_blob(
    struct context *ctx, const char *path, size_t byte_cap, struct blob *blob)
{
    int descriptor = -1;
    struct stat before;
    struct stat after;
    size_t expected = 0U;
    size_t offset = 0U;
    uint8_t extra = 0U;
    ssize_t amount = 0;
    struct sha256 sha;

    descriptor = open(
        path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (descriptor < 0) {
        return fail(ctx, RESULT_INPUT);
    }
    if (fstat(descriptor, &before) != 0 || !S_ISREG(before.st_mode) ||
        before.st_size < 0) {
        (void)close(descriptor);
        return fail(ctx, RESULT_INPUT);
    }
    if ((uintmax_t)before.st_size > (uintmax_t)byte_cap ||
        (uintmax_t)before.st_size > (uintmax_t)SIZE_MAX) {
        (void)close(descriptor);
        return fail(ctx, RESULT_RESOURCE);
    }
    expected = (size_t)before.st_size;
    if (expected != 0U) {
        blob->data = bounded_calloc(ctx, expected, sizeof(*blob->data));
        if (blob->data == NULL) {
            (void)close(descriptor);
            return false;
        }
    }
    while (offset < expected) {
        amount = read(descriptor, blob->data + offset, expected - offset);
        if (amount < 0 && errno == EINTR) {
            continue;
        }
        if (amount <= 0) {
            (void)close(descriptor);
            return fail(ctx, RESULT_INPUT);
        }
        offset += (size_t)amount;
    }
    do {
        amount = read(descriptor, &extra, 1U);
    } while (amount < 0 && errno == EINTR);
    if (amount != 0 || fstat(descriptor, &after) != 0 ||
        before.st_dev != after.st_dev || before.st_ino != after.st_ino ||
        before.st_size != after.st_size) {
        (void)close(descriptor);
        return fail(ctx, RESULT_INPUT);
    }
    if (close(descriptor) != 0) {
        return fail(ctx, RESULT_INPUT);
    }
    blob->size = expected;
    sha256_init(&sha);
    if (blob->size != 0U) {
        sha256_update(&sha, blob->data, blob->size);
    }
    sha256_finish(&sha, blob->digest);
    return true;
}

static bool precheck_blob(
    struct context *ctx,
    struct blob *blob,
    size_t line_cap,
    uint64_t line_count_cap)
{
    size_t index = 0U;
    size_t width = 0U;
    uint64_t lines = UINT64_C(0);

    if (blob->size == 0U || blob->data[blob->size - 1U] != (uint8_t)'\n') {
        return fail(ctx, RESULT_WIRE);
    }
    if (blob->size >= 2U &&
        blob->data[blob->size - 2U] == (uint8_t)'\n') {
        return fail(ctx, RESULT_WIRE);
    }
    for (index = 0U; index < blob->size; ++index) {
        uint8_t byte = blob->data[index];
        if (byte > UINT8_C(0x7f) || byte == (uint8_t)'\r' ||
            byte == (uint8_t)'\t' || byte == UINT8_C(0)) {
            return fail(ctx, RESULT_WIRE);
        }
        if (byte == (uint8_t)'\n') {
            if (width == 0U) {
                return fail(ctx, RESULT_WIRE);
            }
            ++lines;
            if (lines > line_count_cap) {
                return fail(ctx, RESULT_RESOURCE);
            }
            width = 0U;
        } else {
            ++width;
            if (width > line_cap) {
                return fail(ctx, RESULT_RESOURCE);
            }
        }
    }
    if (width != 0U) {
        return fail(ctx, RESULT_INTERNAL);
    }
    blob->line_count = lines;
    return true;
}

struct span {
    const uint8_t *data;
    size_t size;
};

struct line_cursor {
    const struct blob *blob;
    size_t offset;
};

static bool next_line(struct line_cursor *cursor, struct span *line)
{
    const uint8_t *start = NULL;
    const uint8_t *newline = NULL;
    size_t remaining = 0U;

    if (cursor->offset == cursor->blob->size) {
        return false;
    }
    start = cursor->blob->data + cursor->offset;
    remaining = cursor->blob->size - cursor->offset;
    newline = memchr(start, '\n', remaining);
    if (newline == NULL) {
        return false;
    }
    line->data = start;
    line->size = (size_t)(newline - start);
    cursor->offset += line->size + 1U;
    return true;
}

struct token {
    const uint8_t *data;
    size_t size;
};

static bool token_equals(struct token token, const char *text)
{
    size_t width = strlen(text);
    return token.size == width && memcmp(token.data, text, width) == 0;
}

static bool canonical_token_count(
    struct context *ctx, struct span line, size_t *count)
{
    size_t index = 0U;
    size_t tokens = 1U;

    if (line.size == 0U || line.data[0] == (uint8_t)' ' ||
        line.data[line.size - 1U] == (uint8_t)' ') {
        return fail(ctx, RESULT_WIRE);
    }
    for (index = 0U; index < line.size; ++index) {
        if (line.data[index] == (uint8_t)' ') {
            if (index + 1U == line.size ||
                line.data[index + 1U] == (uint8_t)' ') {
                return fail(ctx, RESULT_WIRE);
            }
            ++tokens;
        }
    }
    *count = tokens;
    return true;
}

static bool fill_tokens(
    struct context *ctx,
    struct span line,
    struct token *tokens,
    size_t expected)
{
    size_t begin = 0U;
    size_t count = 0U;
    size_t index = 0U;

    for (index = 0U; index <= line.size; ++index) {
        if (index == line.size || line.data[index] == (uint8_t)' ') {
            if (count >= expected) {
                return fail(ctx, RESULT_INTERNAL);
            }
            tokens[count].data = line.data + begin;
            tokens[count].size = index - begin;
            ++count;
            begin = index + 1U;
        }
    }
    if (count != expected) {
        return fail(ctx, RESULT_INTERNAL);
    }
    return true;
}

static bool parse_unsigned(
    struct context *ctx,
    struct token token,
    uint32_t maximum,
    bool allow_zero,
    uint32_t *output)
{
    uint64_t value = UINT64_C(0);
    size_t index = 0U;

    if (token.size == 0U) {
        return fail(ctx, RESULT_WIRE);
    }
    for (index = 0U; index < token.size; ++index) {
        if (token.data[index] < (uint8_t)'0' ||
            token.data[index] > (uint8_t)'9') {
            return fail(ctx, RESULT_WIRE);
        }
    }
    if (token.size > 1U && token.data[0] == (uint8_t)'0') {
        return fail(ctx, RESULT_WIRE);
    }
    if (!allow_zero && token.size == 1U &&
        token.data[0] == (uint8_t)'0') {
        return fail(ctx, RESULT_WIRE);
    }
    for (index = 0U; index < token.size; ++index) {
        uint32_t digit = (uint32_t)(token.data[index] - (uint8_t)'0');
        if (value > ((uint64_t)maximum - digit) / UINT64_C(10)) {
            return fail(ctx, RESULT_RESOURCE);
        }
        value = value * UINT64_C(10) + digit;
    }
    *output = (uint32_t)value;
    return true;
}

static bool parse_signed_literal(
    struct context *ctx,
    struct token token,
    uint32_t safety_maximum,
    uint32_t semantic_maximum,
    int32_t *output)
{
    bool negative = false;
    struct token magnitude = token;
    uint32_t value = 0U;

    if (token.size > 0U && token.data[0] == (uint8_t)'-') {
        negative = true;
        magnitude.data += 1U;
        magnitude.size -= 1U;
    }
    if (!parse_unsigned(
            ctx, magnitude, safety_maximum, false, &value)) {
        return false;
    }
    if (value > semantic_maximum) {
        return fail(ctx, RESULT_WIRE);
    }
    *output = negative ? -(int32_t)value : (int32_t)value;
    return true;
}

struct occurrence_node {
    struct occurrence_node *previous;
    struct occurrence_node *next;
    uint32_t clause_id;
};

struct clause {
    int32_t *literals;
    struct occurrence_node *occurrences;
    uint32_t width;
};

struct database {
    struct clause **slots;
    size_t capacity;
    uint32_t active_count;
};

struct occurrence_bucket {
    struct occurrence_node *head;
    struct occurrence_node *tail;
};

struct occurrence_index {
    struct occurrence_bucket *buckets;
    uint32_t variable_maximum;
};

struct seen_literals {
    uint32_t *generation;
    uint32_t current_generation;
    uint32_t variable_count;
};

struct assignment {
    uint32_t *generation;
    int8_t *value;
    uint32_t *touched;
    uint32_t current_generation;
    uint32_t touched_count;
    uint32_t variable_count;
};

struct formula_facts {
    uint32_t variable_count;
    uint32_t initial_clause_count;
    uint32_t actual_variable_maximum;
    uint64_t initial_literal_count;
};

struct replay_counters {
    uint32_t actions;
    uint32_t additions;
    uint32_t deletions;
    uint64_t tokens;
    uint64_t learned_literals;
    uint64_t hints;
    uint64_t deletion_ids;
    uint64_t literal_visits;
};

static void clause_destroy(struct clause *clause)
{
    if (clause != NULL) {
        free(clause->occurrences);
        free(clause->literals);
        free(clause);
    }
}

static void database_destroy(struct database *database)
{
    size_t index = 0U;

    if (database->slots != NULL) {
        for (index = 0U; index < database->capacity; ++index) {
            clause_destroy(database->slots[index]);
        }
    }
    free(database->slots);
    database->slots = NULL;
    database->capacity = 0U;
    database->active_count = 0U;
}

static bool database_ensure(
    struct context *ctx, struct database *database, uint32_t identifier)
{
    size_t wanted = (size_t)identifier + 1U;
    size_t next = database->capacity;
    struct clause **grown = NULL;

    if (identifier > MAX_CLAUSE_ID) {
        return fail(ctx, RESULT_RESOURCE);
    }
    if (wanted <= database->capacity) {
        return true;
    }
    if (next < 16U) {
        next = 16U;
    }
    while (next < wanted) {
        size_t ceiling = (size_t)MAX_CLAUSE_ID + 1U;
        if (next > ceiling / 2U) {
            next = ceiling;
        } else {
            next *= 2U;
        }
        if (next < wanted && next == ceiling) {
            return fail(ctx, RESULT_RESOURCE);
        }
    }
    grown = bounded_reallocarray(
        ctx, database->slots, next, sizeof(*database->slots));
    if (grown == NULL) {
        return false;
    }
    (void)memset(
        grown + database->capacity,
        0,
        (next - database->capacity) * sizeof(*database->slots));
    database->slots = grown;
    database->capacity = next;
    return true;
}

static struct clause *database_get(
    const struct database *database, uint32_t identifier)
{
    if ((size_t)identifier >= database->capacity) {
        return NULL;
    }
    return database->slots[identifier];
}

static bool database_insert(
    struct context *ctx,
    struct database *database,
    uint32_t identifier,
    struct clause *clause)
{
    if (!database_ensure(ctx, database, identifier)) {
        return false;
    }
    if (database->slots[identifier] != NULL ||
        database->active_count >= MAX_LIVE_CLAUSES) {
        return fail(ctx, RESULT_INTERNAL);
    }
    database->slots[identifier] = clause;
    ++database->active_count;
    return true;
}

static bool reserve_visits(
    struct context *ctx, struct replay_counters *counters, uint64_t amount)
{
    if (amount > MAX_REPLAY_LITERAL_VISITS - counters->literal_visits) {
        return fail(ctx, RESULT_RESOURCE);
    }
    counters->literal_visits += amount;
    return true;
}

static size_t literal_bucket(int32_t literal)
{
    uint32_t variable =
        literal < 0 ? (uint32_t)(-literal) : (uint32_t)literal;
    return (size_t)(variable - 1U) * 2U + (literal < 0 ? 1U : 0U);
}

static bool occurrence_index_init(
    struct context *ctx,
    struct occurrence_index *index,
    uint32_t variable_maximum)
{
    size_t count = (size_t)variable_maximum * 2U;

    index->variable_maximum = variable_maximum;
    if (count == 0U) {
        return true;
    }
    index->buckets = bounded_calloc(
        ctx, count, sizeof(*index->buckets));
    return index->buckets != NULL;
}

static void occurrence_index_destroy(struct occurrence_index *index)
{
    free(index->buckets);
    index->buckets = NULL;
    index->variable_maximum = 0U;
}

static bool occurrence_insert(
    struct context *ctx,
    struct occurrence_index *index,
    struct replay_counters *counters,
    uint32_t clause_id,
    struct clause *clause)
{
    uint32_t offset = 0U;

    if (!reserve_visits(ctx, counters, clause->width)) {
        return false;
    }
    if (clause->width == 0U) {
        return true;
    }
    clause->occurrences = bounded_calloc(
        ctx, clause->width, sizeof(*clause->occurrences));
    if (clause->occurrences == NULL) {
        return false;
    }
    for (offset = 0U; offset < clause->width; ++offset) {
        size_t bucket_id = literal_bucket(clause->literals[offset]);
        struct occurrence_bucket *bucket = NULL;
        struct occurrence_node *node = &clause->occurrences[offset];
        if (bucket_id >= (size_t)index->variable_maximum * 2U) {
            return fail(ctx, RESULT_INTERNAL);
        }
        bucket = &index->buckets[bucket_id];
        node->clause_id = clause_id;
        node->previous = bucket->tail;
        node->next = NULL;
        if (bucket->tail == NULL) {
            bucket->head = node;
        } else {
            bucket->tail->next = node;
        }
        bucket->tail = node;
    }
    return true;
}

static bool occurrence_delete(
    struct context *ctx,
    struct occurrence_index *index,
    struct replay_counters *counters,
    struct clause *clause)
{
    uint32_t offset = 0U;

    if (!reserve_visits(ctx, counters, clause->width)) {
        return false;
    }
    for (offset = 0U; offset < clause->width; ++offset) {
        size_t bucket_id = literal_bucket(clause->literals[offset]);
        struct occurrence_bucket *bucket = NULL;
        struct occurrence_node *node = &clause->occurrences[offset];
        if (bucket_id >= (size_t)index->variable_maximum * 2U) {
            return fail(ctx, RESULT_INTERNAL);
        }
        bucket = &index->buckets[bucket_id];
        if (node->previous == NULL) {
            if (bucket->head != node) {
                return fail(ctx, RESULT_INTERNAL);
            }
            bucket->head = node->next;
        } else {
            node->previous->next = node->next;
        }
        if (node->next == NULL) {
            if (bucket->tail != node) {
                return fail(ctx, RESULT_INTERNAL);
            }
            bucket->tail = node->previous;
        } else {
            node->next->previous = node->previous;
        }
    }
    return true;
}

static bool seen_literals_init(
    struct context *ctx,
    struct seen_literals *seen,
    uint32_t variable_count)
{
    size_t count = (size_t)variable_count + 1U;

    seen->variable_count = variable_count;
    seen->generation = bounded_calloc(
        ctx, count, sizeof(*seen->generation));
    if (seen->generation == NULL) {
        return false;
    }
    seen->current_generation = 0U;
    return true;
}

static void seen_literals_destroy(struct seen_literals *seen)
{
    free(seen->generation);
    seen->generation = NULL;
    seen->current_generation = 0U;
    seen->variable_count = 0U;
}

static bool seen_literals_begin(
    struct context *ctx, struct seen_literals *seen)
{
    if (seen->current_generation == UINT32_MAX) {
        return fail(ctx, RESULT_INTERNAL);
    }
    ++seen->current_generation;
    return true;
}

static bool seen_literal_add(
    struct context *ctx, struct seen_literals *seen, int32_t literal)
{
    uint32_t variable =
        literal < 0 ? (uint32_t)(-literal) : (uint32_t)literal;
    if (variable == 0U || variable > seen->variable_count) {
        return fail(ctx, RESULT_INTERNAL);
    }
    if (seen->generation[variable] == seen->current_generation) {
        return fail(ctx, RESULT_WIRE);
    }
    seen->generation[variable] = seen->current_generation;
    return true;
}

static bool assignment_init(
    struct context *ctx,
    struct assignment *assignment,
    uint32_t variable_count)
{
    size_t count = (size_t)variable_count + 1U;

    assignment->variable_count = variable_count;
    assignment->generation = bounded_calloc(
        ctx, count, sizeof(*assignment->generation));
    if (assignment->generation == NULL) {
        return false;
    }
    assignment->value = bounded_calloc(
        ctx, count, sizeof(*assignment->value));
    if (assignment->value == NULL) {
        return false;
    }
    assignment->touched = bounded_calloc(
        ctx, count, sizeof(*assignment->touched));
    if (assignment->touched == NULL) {
        return false;
    }
    assignment->current_generation = 0U;
    assignment->touched_count = 0U;
    return true;
}

static void assignment_destroy(struct assignment *assignment)
{
    free(assignment->generation);
    free(assignment->value);
    free(assignment->touched);
    assignment->generation = NULL;
    assignment->value = NULL;
    assignment->touched = NULL;
    assignment->current_generation = 0U;
    assignment->touched_count = 0U;
    assignment->variable_count = 0U;
}

static bool assignment_reset(
    struct context *ctx, struct assignment *assignment)
{
    if (assignment->current_generation == UINT32_MAX) {
        return fail(ctx, RESULT_INTERNAL);
    }
    ++assignment->current_generation;
    assignment->touched_count = 0U;
    return true;
}

enum assignment_result {
    ASSIGNMENT_NEW = 0,
    ASSIGNMENT_SAME,
    ASSIGNMENT_CONFLICT,
    ASSIGNMENT_ERROR
};

static enum assignment_result assignment_set(
    struct context *ctx,
    struct assignment *assignment,
    uint32_t variable,
    int8_t value)
{
    if (variable == 0U || variable > assignment->variable_count ||
        (value != INT8_C(0) && value != INT8_C(1))) {
        (void)fail(ctx, RESULT_INTERNAL);
        return ASSIGNMENT_ERROR;
    }
    if (assignment->generation[variable] ==
        assignment->current_generation) {
        if (assignment->value[variable] == value) {
            return ASSIGNMENT_SAME;
        }
        return ASSIGNMENT_CONFLICT;
    }
    if (assignment->touched_count >= assignment->variable_count) {
        (void)fail(ctx, RESULT_INTERNAL);
        return ASSIGNMENT_ERROR;
    }
    assignment->generation[variable] = assignment->current_generation;
    assignment->value[variable] = value;
    assignment->touched[assignment->touched_count++] = variable;
    return ASSIGNMENT_NEW;
}

static int assignment_literal_value(
    const struct assignment *assignment, int32_t literal)
{
    uint32_t variable =
        literal < 0 ? (uint32_t)(-literal) : (uint32_t)literal;
    int value = 0;

    if (assignment->generation[variable] !=
        assignment->current_generation) {
        return -1;
    }
    value = assignment->value[variable] != 0 ? 1 : 0;
    return literal < 0 ? 1 - value : value;
}

static bool assignment_copy(
    struct context *ctx,
    struct assignment *destination,
    const struct assignment *source)
{
    uint32_t index = 0U;

    if (!assignment_reset(ctx, destination)) {
        return false;
    }
    for (index = 0U; index < source->touched_count; ++index) {
        uint32_t variable = source->touched[index];
        enum assignment_result result = assignment_set(
            ctx, destination, variable, source->value[variable]);
        if (result != ASSIGNMENT_NEW) {
            return fail(ctx, RESULT_INTERNAL);
        }
    }
    return true;
}

static struct clause *allocate_clause(
    struct context *ctx, uint32_t width)
{
    struct clause *clause = bounded_calloc(ctx, 1U, sizeof(*clause));

    if (clause == NULL) {
        return NULL;
    }
    clause->width = width;
    if (width != 0U) {
        clause->literals = bounded_calloc(
            ctx, width, sizeof(*clause->literals));
        if (clause->literals == NULL) {
            clause_destroy(clause);
            return NULL;
        }
    }
    return clause;
}

static bool parse_header(
    struct context *ctx,
    struct span line,
    uint32_t *variable_count,
    uint32_t *clause_count)
{
    struct token tokens[4];
    size_t count = 0U;

    if (!canonical_token_count(ctx, line, &count) || count != 4U) {
        return fail(ctx, RESULT_WIRE);
    }
    if (!fill_tokens(ctx, line, tokens, 4U)) {
        return false;
    }
    if (!token_equals(tokens[0], "p") || !token_equals(tokens[1], "cnf")) {
        return fail(ctx, RESULT_WIRE);
    }
    if (!parse_unsigned(
            ctx, tokens[2], MAX_VARIABLES, true, variable_count) ||
        !parse_unsigned(
            ctx, tokens[3], MAX_INITIAL_CLAUSES, true, clause_count)) {
        return false;
    }
    if (*clause_count > MAX_CLAUSE_ID ||
        *clause_count > MAX_LIVE_CLAUSES) {
        return fail(ctx, RESULT_RESOURCE);
    }
    return true;
}

static bool parse_initial_clause(
    struct context *ctx,
    struct span line,
    uint32_t variable_count,
    struct seen_literals *seen,
    uint64_t *total_literals,
    uint32_t *actual_variable_maximum,
    struct clause **output)
{
    size_t token_count = 0U;
    size_t index = 0U;
    uint32_t width = 0U;
    struct token *tokens = NULL;
    struct clause *clause = NULL;

    if (!canonical_token_count(ctx, line, &token_count)) {
        return false;
    }
    if (token_count == 0U || token_count - 1U > MAX_INITIAL_CLAUSE_WIDTH) {
        return fail(ctx, RESULT_RESOURCE);
    }
    width = (uint32_t)(token_count - 1U);
    if ((uint64_t)width > MAX_INITIAL_LITERALS - *total_literals) {
        return fail(ctx, RESULT_RESOURCE);
    }
    tokens = bounded_calloc(ctx, token_count, sizeof(*tokens));
    if (tokens == NULL) {
        return false;
    }
    if (!fill_tokens(ctx, line, tokens, token_count)) {
        free(tokens);
        return false;
    }
    if (!token_equals(tokens[token_count - 1U], "0")) {
        free(tokens);
        return fail(ctx, RESULT_WIRE);
    }
    for (index = 0U; index + 1U < token_count; ++index) {
        if (token_equals(tokens[index], "0")) {
            free(tokens);
            return fail(ctx, RESULT_WIRE);
        }
    }
    clause = allocate_clause(ctx, width);
    if (clause == NULL) {
        free(tokens);
        return false;
    }
    if (!seen_literals_begin(ctx, seen)) {
        free(tokens);
        clause_destroy(clause);
        return false;
    }
    for (index = 0U; index < width; ++index) {
        int32_t literal = 0;
        uint32_t variable = 0U;
        if (!parse_signed_literal(
                ctx,
                tokens[index],
                MAX_VARIABLES,
                variable_count,
                &literal) ||
            !seen_literal_add(ctx, seen, literal)) {
            free(tokens);
            clause_destroy(clause);
            return false;
        }
        clause->literals[index] = literal;
        variable = literal < 0 ? (uint32_t)(-literal) : (uint32_t)literal;
        if (variable > *actual_variable_maximum) {
            *actual_variable_maximum = variable;
        }
    }
    *total_literals += width;
    *output = clause;
    free(tokens);
    return true;
}

static bool parse_formula(
    struct context *ctx,
    const struct blob *formula,
    struct database *database,
    struct occurrence_index *occurrences,
    struct seen_literals *seen,
    struct replay_counters *counters,
    struct formula_facts *facts)
{
    struct line_cursor cursor = {formula, 0U};
    struct span line;
    uint32_t clause_id = 0U;

    if (!next_line(&cursor, &line) ||
        !parse_header(
            ctx, line, &facts->variable_count, &facts->initial_clause_count)) {
        return false;
    }
    if (formula->line_count != (uint64_t)facts->initial_clause_count +
                                   UINT64_C(1)) {
        return fail(ctx, RESULT_WIRE);
    }
    if (!seen_literals_init(ctx, seen, facts->variable_count) ||
        !database_ensure(
            ctx,
            database,
            facts->initial_clause_count == 0U
                ? 1U
                : facts->initial_clause_count)) {
        return false;
    }
    for (clause_id = 1U; clause_id <= facts->initial_clause_count;
         ++clause_id) {
        struct clause *clause = NULL;
        if (!next_line(&cursor, &line) ||
            !parse_initial_clause(
                ctx,
                line,
                facts->variable_count,
                seen,
                &facts->initial_literal_count,
                &facts->actual_variable_maximum,
                &clause)) {
            return false;
        }
        if (!database_insert(ctx, database, clause_id, clause)) {
            clause_destroy(clause);
            return false;
        }
    }
    if (cursor.offset != formula->size) {
        return fail(ctx, RESULT_INTERNAL);
    }
    if (!occurrence_index_init(
            ctx, occurrences, facts->actual_variable_maximum)) {
        return false;
    }
    for (clause_id = 1U; clause_id <= facts->initial_clause_count;
         ++clause_id) {
        struct clause *clause = database_get(database, clause_id);
        if (clause == NULL ||
            !occurrence_insert(
                ctx, occurrences, counters, clause_id, clause)) {
            return false;
        }
    }
    return true;
}

struct action_shape {
    bool deletion;
    size_t token_count;
    size_t first_zero;
    size_t literal_count;
    size_t hint_count;
    size_t deletion_id_count;
};

static bool scan_action_shape(
    struct context *ctx, struct span line, struct action_shape *shape)
{
    size_t token_count = 0U;
    size_t token_index = 0U;
    size_t begin = 0U;
    size_t index = 0U;
    size_t zero_count = 0U;
    size_t d_count = 0U;
    bool first_is_one = false;
    bool second_is_d = false;
    bool last_is_zero = false;

    (void)memset(shape, 0, sizeof(*shape));
    shape->first_zero = SIZE_MAX;
    if (!canonical_token_count(ctx, line, &token_count)) {
        return false;
    }
    for (index = 0U; index <= line.size; ++index) {
        if (index == line.size || line.data[index] == (uint8_t)' ') {
            struct token token = {line.data + begin, index - begin};
            bool is_one = token_equals(token, "1");
            bool is_zero = token_equals(token, "0");
            bool is_d = token_equals(token, "d");
            if (token_index == 0U) {
                first_is_one = is_one;
            } else if (token_index == 1U) {
                second_is_d = is_d;
            }
            if (is_zero) {
                ++zero_count;
                if (shape->first_zero == SIZE_MAX) {
                    shape->first_zero = token_index;
                }
            }
            if (is_d) {
                ++d_count;
            }
            last_is_zero = is_zero;
            ++token_index;
            begin = index + 1U;
        }
    }
    if (token_index != token_count) {
        return fail(ctx, RESULT_INTERNAL);
    }
    shape->token_count = token_count;
    if (second_is_d) {
        if (!first_is_one || d_count != 1U || zero_count != 1U ||
            !last_is_zero || token_count < 4U) {
            return fail(ctx, RESULT_WIRE);
        }
        shape->deletion = true;
        shape->deletion_id_count = token_count - 3U;
        if (shape->deletion_id_count == 0U) {
            return fail(ctx, RESULT_WIRE);
        }
        return true;
    }
    if (d_count != 0U || token_count < 3U || zero_count != 2U ||
        !last_is_zero || shape->first_zero == SIZE_MAX ||
        shape->first_zero == 0U ||
        shape->first_zero == token_count - 1U) {
        return fail(ctx, RESULT_WIRE);
    }
    shape->literal_count = shape->first_zero - 1U;
    shape->hint_count = token_count - shape->first_zero - 2U;
    return true;
}

static bool action_shape_within_caps(
    struct context *ctx,
    const struct action_shape *shape,
    const struct database *database,
    const struct replay_counters *counters)
{
    if ((uint64_t)shape->token_count > MAX_TOKENS - counters->tokens) {
        return fail(ctx, RESULT_RESOURCE);
    }
    if (shape->deletion) {
        if (counters->deletions >= MAX_DELETIONS ||
            (uint64_t)shape->deletion_id_count >
                MAX_DELETION_IDS - counters->deletion_ids) {
            return fail(ctx, RESULT_RESOURCE);
        }
        return true;
    }
    if (counters->additions >= MAX_ADDITIONS ||
        database->active_count >= MAX_LIVE_CLAUSES ||
        (uint64_t)shape->literal_count >
            MAX_LEARNED_LITERALS - counters->learned_literals ||
        (uint64_t)shape->hint_count > MAX_HINTS - counters->hints) {
        return fail(ctx, RESULT_RESOURCE);
    }
    return true;
}

static bool assume_clause_false(
    struct context *ctx,
    struct assignment *assignment,
    const struct clause *clause,
    struct replay_counters *counters,
    bool *conflict)
{
    uint32_t index = 0U;

    *conflict = false;
    if (!reserve_visits(ctx, counters, clause->width)) {
        return false;
    }
    for (index = 0U; index < clause->width; ++index) {
        int32_t literal = clause->literals[index];
        uint32_t variable =
            literal < 0 ? (uint32_t)(-literal) : (uint32_t)literal;
        int8_t value = (int8_t)(literal < 0 ? 1 : 0);
        enum assignment_result result = assignment_set(
            ctx, assignment, variable, value);
        if (result == ASSIGNMENT_CONFLICT) {
            *conflict = true;
            return true;
        }
        if (result == ASSIGNMENT_ERROR) {
            return false;
        }
    }
    return true;
}

static bool assume_partner_remainder_false(
    struct context *ctx,
    struct assignment *assignment,
    const struct clause *partner,
    int32_t pivot,
    struct replay_counters *counters,
    bool *conflict)
{
    uint32_t index = 0U;
    bool found_opposite = false;

    *conflict = false;
    if (!reserve_visits(ctx, counters, partner->width)) {
        return false;
    }
    for (index = 0U; index < partner->width; ++index) {
        int32_t literal = partner->literals[index];
        uint32_t variable = 0U;
        int8_t value = INT8_C(0);
        enum assignment_result result;
        if (literal == -pivot) {
            if (found_opposite) {
                return fail(ctx, RESULT_INTERNAL);
            }
            found_opposite = true;
            continue;
        }
        variable = literal < 0 ? (uint32_t)(-literal) : (uint32_t)literal;
        value = (int8_t)(literal < 0 ? 1 : 0);
        result = assignment_set(ctx, assignment, variable, value);
        if (result == ASSIGNMENT_CONFLICT) {
            *conflict = true;
            return true;
        }
        if (result == ASSIGNMENT_ERROR) {
            return false;
        }
    }
    if (!found_opposite) {
        return fail(ctx, RESULT_INTERNAL);
    }
    return true;
}

static bool apply_hint(
    struct context *ctx,
    const struct database *database,
    struct assignment *assignment,
    uint32_t hint,
    struct replay_counters *counters,
    bool *conflict)
{
    const struct clause *clause = database_get(database, hint);
    uint32_t index = 0U;
    uint32_t unknown_count = 0U;
    int32_t unknown_literal = 0;

    *conflict = false;
    if (clause == NULL) {
        return fail(ctx, RESULT_SEMANTIC);
    }
    if (!reserve_visits(ctx, counters, clause->width)) {
        return false;
    }
    for (index = 0U; index < clause->width; ++index) {
        int value = assignment_literal_value(
            assignment, clause->literals[index]);
        if (value == 1) {
            return fail(ctx, RESULT_SEMANTIC);
        }
        if (value < 0) {
            ++unknown_count;
            unknown_literal = clause->literals[index];
            if (unknown_count > 1U) {
                return fail(ctx, RESULT_SEMANTIC);
            }
        }
    }
    if (unknown_count == 0U) {
        *conflict = true;
        return true;
    }
    {
        uint32_t variable = unknown_literal < 0
                                ? (uint32_t)(-unknown_literal)
                                : (uint32_t)unknown_literal;
        int8_t value = (int8_t)(unknown_literal < 0 ? 0 : 1);
        enum assignment_result result = assignment_set(
            ctx, assignment, variable, value);
        if (result != ASSIGNMENT_NEW) {
            return fail(ctx, RESULT_INTERNAL);
        }
    }
    return true;
}

static bool guided_conflict(
    struct context *ctx,
    const struct database *database,
    struct assignment *assignment,
    const int32_t *hints,
    size_t count,
    struct replay_counters *counters)
{
    size_t index = 0U;

    if (count == 0U) {
        return fail(ctx, RESULT_SEMANTIC);
    }
    for (index = 0U; index < count; ++index) {
        bool conflict = false;
        if (hints[index] <= 0 ||
            !apply_hint(
                ctx,
                database,
                assignment,
                (uint32_t)hints[index],
                counters,
                &conflict)) {
            return false;
        }
        if (conflict) {
            if (index + 1U != count) {
                return fail(ctx, RESULT_SEMANTIC);
            }
            return true;
        }
    }
    return fail(ctx, RESULT_SEMANTIC);
}

static bool nonconflicting_prefix(
    struct context *ctx,
    const struct database *database,
    struct assignment *assignment,
    const int32_t *hints,
    size_t count,
    struct replay_counters *counters)
{
    size_t index = 0U;

    for (index = 0U; index < count; ++index) {
        bool conflict = false;
        if (hints[index] <= 0 ||
            !apply_hint(
                ctx,
                database,
                assignment,
                (uint32_t)hints[index],
                counters,
                &conflict)) {
            return false;
        }
        if (conflict) {
            return fail(ctx, RESULT_SEMANTIC);
        }
    }
    return true;
}

static bool references_are_active(
    struct context *ctx,
    const struct database *database,
    const int32_t *hints,
    size_t count)
{
    size_t index = 0U;

    for (index = 0U; index < count; ++index) {
        uint32_t identifier = hints[index] < 0
                                  ? (uint32_t)(-hints[index])
                                  : (uint32_t)hints[index];
        if (identifier == 0U || database_get(database, identifier) == NULL) {
            return fail(ctx, RESULT_SEMANTIC);
        }
    }
    return true;
}

static bool check_addition(
    struct context *ctx,
    const struct database *database,
    const struct occurrence_index *occurrences,
    struct assignment *base,
    struct assignment *local,
    const struct clause *learned,
    const int32_t *hints,
    size_t hint_count,
    struct replay_counters *counters)
{
    size_t first_group = hint_count;
    size_t index = 0U;
    bool assumption_conflict = false;

    if (!references_are_active(ctx, database, hints, hint_count) ||
        !assignment_reset(ctx, base) ||
        !assume_clause_false(
            ctx, base, learned, counters, &assumption_conflict)) {
        return false;
    }
    if (assumption_conflict) {
        return fail(ctx, RESULT_WIRE);
    }
    for (index = 0U; index < hint_count; ++index) {
        if (hints[index] < 0) {
            first_group = index;
            break;
        }
    }
    if (first_group == hint_count) {
        return guided_conflict(
            ctx, database, base, hints, hint_count, counters);
    }
    if (learned->width == 0U) {
        return fail(ctx, RESULT_WIRE);
    }
    {
        int32_t pivot = learned->literals[0];
        size_t bucket_id = literal_bucket(-pivot);
        struct occurrence_node *expected = NULL;
        size_t position = first_group;

        if (bucket_id >= (size_t)occurrences->variable_maximum * 2U) {
            return fail(ctx, RESULT_INTERNAL);
        }
        expected = occurrences->buckets[bucket_id].head;
        while (position < hint_count) {
            uint32_t target = 0U;
            if (hints[position] >= 0) {
                return fail(ctx, RESULT_INTERNAL);
            }
            target = (uint32_t)(-hints[position]);
            if (expected == NULL || expected->clause_id != target) {
                return fail(ctx, RESULT_SEMANTIC);
            }
            expected = expected->next;
            ++position;
            while (position < hint_count && hints[position] > 0) {
                ++position;
            }
        }
        if (expected != NULL) {
            return fail(ctx, RESULT_SEMANTIC);
        }
        if (!nonconflicting_prefix(
                ctx,
                database,
                base,
                hints,
                first_group,
                counters)) {
            return false;
        }
        position = first_group;
        while (position < hint_count) {
            uint32_t target = (uint32_t)(-hints[position]);
            size_t group_begin = position + 1U;
            size_t group_end = group_begin;
            const struct clause *partner = database_get(database, target);
            bool immediate_conflict = false;

            while (group_end < hint_count && hints[group_end] > 0) {
                ++group_end;
            }
            if (partner == NULL) {
                return fail(ctx, RESULT_INTERNAL);
            }
            if (!reserve_visits(ctx, counters, base->touched_count) ||
                !assignment_copy(ctx, local, base) ||
                !assume_partner_remainder_false(
                    ctx,
                    local,
                    partner,
                    pivot,
                    counters,
                    &immediate_conflict)) {
                return false;
            }
            if (immediate_conflict) {
                if (group_begin != group_end) {
                    return fail(ctx, RESULT_SEMANTIC);
                }
            } else if (!guided_conflict(
                           ctx,
                           database,
                           local,
                           hints + group_begin,
                           group_end - group_begin,
                           counters)) {
                return false;
            }
            position = group_end;
        }
    }
    return true;
}

static bool parse_proof_reference(
    struct context *ctx, struct token token, int32_t *output)
{
    bool negative = false;
    struct token magnitude = token;
    uint32_t identifier = 0U;

    if (token.size > 0U && token.data[0] == (uint8_t)'-') {
        negative = true;
        magnitude.data += 1U;
        magnitude.size -= 1U;
    }
    if (!parse_unsigned(
            ctx, magnitude, MAX_CLAUSE_ID, false, &identifier)) {
        return false;
    }
    *output = negative ? -(int32_t)identifier : (int32_t)identifier;
    return true;
}

static bool process_deletion(
    struct context *ctx,
    struct token *tokens,
    const struct action_shape *shape,
    struct database *database,
    struct occurrence_index *occurrences,
    struct replay_counters *counters)
{
    uint32_t *identifiers = NULL;
    size_t index = 0U;

    if (!token_equals(tokens[0], "1") ||
        !token_equals(tokens[1], "d") ||
        !token_equals(tokens[shape->token_count - 1U], "0")) {
        return fail(ctx, RESULT_WIRE);
    }
    identifiers = bounded_calloc(
        ctx, shape->deletion_id_count, sizeof(*identifiers));
    if (identifiers == NULL) {
        return false;
    }
    for (index = 0U; index < shape->deletion_id_count; ++index) {
        uint32_t identifier = 0U;
        if (!parse_unsigned(
                ctx,
                tokens[index + 2U],
                MAX_CLAUSE_ID,
                false,
                &identifier)) {
            free(identifiers);
            return false;
        }
        if (index > 0U && identifiers[index - 1U] >= identifier) {
            free(identifiers);
            return fail(ctx, RESULT_WIRE);
        }
        if (database_get(database, identifier) == NULL) {
            free(identifiers);
            return fail(ctx, RESULT_SEMANTIC);
        }
        identifiers[index] = identifier;
    }
    for (index = 0U; index < shape->deletion_id_count; ++index) {
        uint32_t identifier = identifiers[index];
        struct clause *clause = database_get(database, identifier);
        if (clause == NULL ||
            !occurrence_delete(ctx, occurrences, counters, clause)) {
            free(identifiers);
            return false;
        }
        database->slots[identifier] = NULL;
        --database->active_count;
        clause_destroy(clause);
    }
    counters->deletion_ids += shape->deletion_id_count;
    ++counters->deletions;
    free(identifiers);
    return true;
}

static bool parse_learned_clause(
    struct context *ctx,
    struct token *tokens,
    const struct action_shape *shape,
    uint32_t actual_variable_maximum,
    struct seen_literals *seen,
    struct clause **output)
{
    struct clause *learned = NULL;
    size_t index = 0U;

    if (shape->literal_count > UINT32_MAX) {
        return fail(ctx, RESULT_RESOURCE);
    }
    learned = allocate_clause(ctx, (uint32_t)shape->literal_count);
    if (learned == NULL) {
        return false;
    }
    if (!seen_literals_begin(ctx, seen)) {
        clause_destroy(learned);
        return false;
    }
    for (index = 0U; index < shape->literal_count; ++index) {
        int32_t literal = 0;
        if (!parse_signed_literal(
                ctx,
                tokens[index + 1U],
                MAX_VARIABLES,
                actual_variable_maximum,
                &literal) ||
            !seen_literal_add(ctx, seen, literal)) {
            clause_destroy(learned);
            return false;
        }
        learned->literals[index] = literal;
    }
    *output = learned;
    return true;
}

static bool parse_hints(
    struct context *ctx,
    struct token *tokens,
    const struct action_shape *shape,
    int32_t **output)
{
    int32_t *hints = NULL;
    size_t index = 0U;
    size_t begin = shape->first_zero + 1U;

    if (shape->hint_count == 0U) {
        *output = NULL;
        return true;
    }
    hints = bounded_calloc(ctx, shape->hint_count, sizeof(*hints));
    if (hints == NULL) {
        return false;
    }
    for (index = 0U; index < shape->hint_count; ++index) {
        if (!parse_proof_reference(
                ctx, tokens[begin + index], &hints[index])) {
            free(hints);
            return false;
        }
    }
    *output = hints;
    return true;
}

static bool process_addition(
    struct context *ctx,
    struct token *tokens,
    const struct action_shape *shape,
    uint32_t actual_variable_maximum,
    uint32_t expected_identifier,
    struct database *database,
    struct occurrence_index *occurrences,
    struct seen_literals *seen,
    struct assignment *base,
    struct assignment *local,
    struct replay_counters *counters,
    bool *added_empty)
{
    uint32_t identifier = 0U;
    struct clause *learned = NULL;
    int32_t *hints = NULL;

    *added_empty = false;
    if (!parse_unsigned(
            ctx, tokens[0], MAX_CLAUSE_ID, false, &identifier)) {
        return false;
    }
    if (identifier != expected_identifier) {
        return fail(ctx, RESULT_WIRE);
    }
    if (!token_equals(tokens[shape->first_zero], "0") ||
        !token_equals(tokens[shape->token_count - 1U], "0")) {
        return fail(ctx, RESULT_INTERNAL);
    }
    if (!database_ensure(ctx, database, identifier) ||
        !parse_learned_clause(
            ctx,
            tokens,
            shape,
            actual_variable_maximum,
            seen,
            &learned) ||
        !parse_hints(ctx, tokens, shape, &hints)) {
        clause_destroy(learned);
        free(hints);
        return false;
    }
    if (!check_addition(
            ctx,
            database,
            occurrences,
            base,
            local,
            learned,
            hints,
            shape->hint_count,
            counters) ||
        !occurrence_insert(
            ctx, occurrences, counters, identifier, learned) ||
        !database_insert(ctx, database, identifier, learned)) {
        clause_destroy(learned);
        free(hints);
        return false;
    }
    counters->learned_literals += shape->literal_count;
    counters->hints += shape->hint_count;
    ++counters->additions;
    *added_empty = learned->width == 0U;
    free(hints);
    return true;
}

static bool replay_proof(
    struct context *ctx,
    const struct blob *proof,
    const struct formula_facts *facts,
    struct database *database,
    struct occurrence_index *occurrences,
    struct seen_literals *seen,
    struct replay_counters *counters,
    uint32_t *final_empty_clause_id)
{
    struct line_cursor cursor = {proof, 0U};
    struct span line;
    struct assignment base;
    struct assignment local;
    uint32_t expected_identifier = facts->initial_clause_count + 1U;
    bool final_empty_seen = false;
    bool assignments_ready = false;

    (void)memset(&base, 0, sizeof(base));
    (void)memset(&local, 0, sizeof(local));
    if (expected_identifier > MAX_CLAUSE_ID) {
        return fail(ctx, RESULT_RESOURCE);
    }
    if (!assignment_init(
            ctx, &base, facts->actual_variable_maximum) ||
        !assignment_init(
            ctx, &local, facts->actual_variable_maximum)) {
        assignment_destroy(&base);
        assignment_destroy(&local);
        return false;
    }
    assignments_ready = true;
    while (next_line(&cursor, &line)) {
        struct action_shape shape;
        struct token *tokens = NULL;
        bool added_empty = false;

        if (final_empty_seen) {
            (void)fail(ctx, RESULT_WIRE);
            goto cleanup;
        }
        if (counters->actions >= MAX_ACTIONS ||
            !scan_action_shape(ctx, line, &shape) ||
            !action_shape_within_caps(
                ctx, &shape, database, counters)) {
            goto cleanup;
        }
        tokens = bounded_calloc(
            ctx, shape.token_count, sizeof(*tokens));
        if (tokens == NULL ||
            !fill_tokens(ctx, line, tokens, shape.token_count)) {
            free(tokens);
            goto cleanup;
        }
        ++counters->actions;
        counters->tokens += shape.token_count;
        if (shape.deletion) {
            if (!process_deletion(
                    ctx,
                    tokens,
                    &shape,
                    database,
                    occurrences,
                    counters)) {
                free(tokens);
                goto cleanup;
            }
        } else {
            if (!process_addition(
                    ctx,
                    tokens,
                    &shape,
                    facts->actual_variable_maximum,
                    expected_identifier,
                    database,
                    occurrences,
                    seen,
                    &base,
                    &local,
                    counters,
                    &added_empty)) {
                free(tokens);
                goto cleanup;
            }
            if (expected_identifier == MAX_CLAUSE_ID) {
                if (!added_empty) {
                    (void)fail(ctx, RESULT_RESOURCE);
                    free(tokens);
                    goto cleanup;
                }
            } else {
                ++expected_identifier;
            }
            if (added_empty) {
                final_empty_seen = true;
                *final_empty_clause_id = expected_identifier == MAX_CLAUSE_ID
                                             ? MAX_CLAUSE_ID
                                             : expected_identifier - 1U;
            }
        }
        free(tokens);
    }
    if (cursor.offset != proof->size) {
        (void)fail(ctx, RESULT_INTERNAL);
        goto cleanup;
    }
    if (!final_empty_seen) {
        (void)fail(ctx, RESULT_SEMANTIC);
        goto cleanup;
    }
    assignment_destroy(&base);
    assignment_destroy(&local);
    return true;

cleanup:
    if (assignments_ready) {
        assignment_destroy(&base);
        assignment_destroy(&local);
    }
    return false;
}

static const char *result_reason(enum result_kind result)
{
    switch (result) {
    case RESULT_WIRE:
        return "wire";
    case RESULT_SEMANTIC:
        return "semantic";
    case RESULT_RESOURCE:
        return "resource";
    case RESULT_INPUT:
        return "input";
    case RESULT_USAGE:
        return "usage";
    case RESULT_INTERNAL:
        return "internal";
    case RESULT_OK:
        return "none";
    }
    return "internal";
}

static int result_exit_code(enum result_kind result)
{
    switch (result) {
    case RESULT_OK:
        return 0;
    case RESULT_WIRE:
    case RESULT_SEMANTIC:
        return 2;
    case RESULT_RESOURCE:
        return 3;
    case RESULT_USAGE:
        return 64;
    case RESULT_INPUT:
        return 66;
    case RESULT_INTERNAL:
        return 70;
    }
    return 70;
}

static void print_rejection(enum result_kind result)
{
    (void)printf(
        "{\"result_version\":1,\"status\":\"rejected\","
        "\"reason\":\"%s\"}\n",
        result_reason(result));
}

static void print_conformant(
    const struct blob *formula,
    const struct blob *proof,
    const struct formula_facts *facts,
    const struct replay_counters *counters,
    uint32_t final_empty_clause_id)
{
    char formula_digest[65];
    char proof_digest[65];

    digest_hex(formula->digest, formula_digest);
    digest_hex(proof->digest, proof_digest);
    (void)printf(
        "{\"result_version\":1,\"status\":\"conformant\","
        "\"profile\":\"%s\","
        "\"formula_payload_digest\":\"sha256:%s\","
        "\"proof_payload_digest\":\"sha256:%s\","
        "\"formula_byte_count\":%zu,\"proof_byte_count\":%zu,"
        "\"formula_variable_count\":%" PRIu32 ","
        "\"formula_clause_count\":%" PRIu32 ","
        "\"proof_step_count\":%" PRIu32 ","
        "\"addition_count\":%" PRIu32 ","
        "\"deletion_count\":%" PRIu32 ","
        "\"final_empty_clause_id\":%" PRIu32 ","
        "\"replay_literal_visits\":%" PRIu64 "}\n",
        PROFILE_NAME,
        formula_digest,
        proof_digest,
        formula->size,
        proof->size,
        facts->variable_count,
        facts->initial_clause_count,
        counters->actions,
        counters->additions,
        counters->deletions,
        final_empty_clause_id,
        counters->literal_visits);
}

int main(int argc, char **argv)
{
    struct context ctx = {RESULT_OK};
    struct blob formula;
    struct blob proof;
    struct database database;
    struct occurrence_index occurrences;
    struct seen_literals seen;
    struct replay_counters counters;
    struct formula_facts facts;
    uint32_t final_empty_clause_id = 0U;
    bool conformant = false;

    (void)memset(&formula, 0, sizeof(formula));
    (void)memset(&proof, 0, sizeof(proof));
    (void)memset(&database, 0, sizeof(database));
    (void)memset(&occurrences, 0, sizeof(occurrences));
    (void)memset(&seen, 0, sizeof(seen));
    (void)memset(&counters, 0, sizeof(counters));
    (void)memset(&facts, 0, sizeof(facts));

    if (argc != 3 || argv == NULL || argv[1] == NULL || argv[2] == NULL) {
        ctx.result = RESULT_USAGE;
        print_rejection(ctx.result);
        return result_exit_code(ctx.result);
    }
    if (!read_regular_blob(
            &ctx, argv[1], MAX_FORMULA_BYTES, &formula) ||
        !read_regular_blob(&ctx, argv[2], MAX_PROOF_BYTES, &proof) ||
        !precheck_blob(
            &ctx,
            &formula,
            MAX_FORMULA_LINE_BYTES,
            (uint64_t)MAX_INITIAL_CLAUSES + UINT64_C(1)) ||
        !precheck_blob(
            &ctx, &proof, MAX_PROOF_LINE_BYTES, MAX_ACTIONS) ||
        !parse_formula(
            &ctx,
            &formula,
            &database,
            &occurrences,
            &seen,
            &counters,
            &facts) ||
        !replay_proof(
            &ctx,
            &proof,
            &facts,
            &database,
            &occurrences,
            &seen,
            &counters,
            &final_empty_clause_id)) {
        conformant = false;
    } else {
        conformant = true;
    }

    if (conformant) {
        print_conformant(
            &formula, &proof, &facts, &counters, final_empty_clause_id);
    } else {
        if (ctx.result == RESULT_OK) {
            ctx.result = RESULT_INTERNAL;
        }
        print_rejection(ctx.result);
    }

    seen_literals_destroy(&seen);
    occurrence_index_destroy(&occurrences);
    database_destroy(&database);
    blob_destroy(&proof);
    blob_destroy(&formula);
    return result_exit_code(ctx.result);
}
