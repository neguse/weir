/* Connect tokens: issued by a backend that shares server_key with the server. The public
 * part gives the client its keys; the private part gives the server the same keys, the
 * client id and user data, readable by nobody else. Resume tokens use the same format. */
#include "weir_internal.h"

void weir_token_build(uint8_t *out, const uint8_t *server_key, uint32_t version, uint8_t kind, uint64_t expire_s,
                      uint64_t client_id, const uint8_t *user_data, const uint8_t *random)
{
    uint8_t plain[WEIR_TOKEN_PRIVATE];
    weir_st32(out, version);
    out[WEIR_TOK_KIND] = kind;
    weir_st64(out + WEIR_TOK_EXPIRE, expire_s);
    weir_st64(out + WEIR_TOK_CLIENT, client_id);
    memcpy(out + WEIR_TOK_C2S, random, 32);
    memcpy(out + WEIR_TOK_S2C, random + 32, 32);
    memcpy(out + WEIR_TOK_NONCE, random + 64, 24);
    weir_st32(plain, version);
    weir_st64(plain + 4, client_id);
    memcpy(plain + 12, random, 64);
    memcpy(plain + 76, user_data, WEIR_USER_DATA);
    weir_token_seal(out, server_key, plain);
    memset(plain, 0, sizeof plain);
}

size_t weir_token_write(uint8_t *out, size_t cap, const uint8_t *server_key, uint32_t version, uint64_t expire_s,
                        uint64_t client_id, const uint8_t *user_data, const uint8_t *random)
{
    if (!out || cap < WEIR_TOKEN_SIZE || !server_key || !user_data || !random) return 0;
    weir_token_build(out, server_key, version, 0, expire_s, client_id, user_data, random);
    return WEIR_TOKEN_SIZE;
}

/* Seals plain into the token at out, whose kind, expiry and nonce are already set. */
void weir_token_seal(uint8_t *out, const uint8_t *server_key, const uint8_t *plain)
{
    weir_xaead_seal(server_key, out + WEIR_TOK_NONCE, out + WEIR_TOK_KIND, 9, plain, WEIR_TOKEN_PRIVATE,
                    out + WEIR_TOK_SEALED, out + WEIR_TOK_SEALED + WEIR_TOKEN_PRIVATE);
}

/* core: kind, expiry, nonce and sealed part as carried in a request. */
int weir_token_open(const uint8_t *core, const uint8_t *server_key, uint8_t *plain)
{
    return weir_xaead_open(server_key, core + 9, core, 9, core + 33, WEIR_TOKEN_PRIVATE, core + 33 + WEIR_TOKEN_PRIVATE,
                           plain);
}

void weir_hs_nonce(uint8_t *nonce, uint32_t kind, uint64_t seq)
{
    weir_st32(nonce, kind);
    weir_st64(nonce + 4, seq);
}
