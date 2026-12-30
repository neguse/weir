/* Connect tokens: issued by a backend that shares server_key with the server. The public
 * part gives the client two keys; the private part gives the server the same keys, the
 * client id and user data, readable by nobody else. Resume tokens use the same format. */
#include "weir_internal.h"

size_t weir_token_write(uint8_t *out, size_t cap, const uint8_t *server_key, uint32_t version, uint64_t expire_s,
                        uint64_t client_id, const uint8_t *user_data, const uint8_t *random)
{
    uint8_t plain[WEIR_TOKEN_PRIVATE], *core;
    if (!out || cap < WEIR_TOKEN_SIZE || !server_key || !user_data || !random) return 0;
    core = out + WEIR_TOK_CORE;
    weir_st32(out, version);
    weir_st64(out + WEIR_TOK_CLIENT, client_id);
    memcpy(out + WEIR_TOK_C2S, random, 32);
    memcpy(out + WEIR_TOK_S2C, random + 32, 32);
    weir_st64(core, expire_s);
    memcpy(core + 8, random + 64, 24);
    weir_st32(plain, version);
    weir_st64(plain + 4, client_id);
    memcpy(plain + 12, random, 64);
    memcpy(plain + 76, user_data, WEIR_USER_DATA);
    weir_xaead_seal(server_key, core + 8, core, 8, plain, WEIR_TOKEN_PRIVATE, core + 32,
                    core + 32 + WEIR_TOKEN_PRIVATE);
    memset(plain, 0, sizeof plain);
    return WEIR_TOKEN_SIZE;
}

int weir_token_open(const uint8_t *core, const uint8_t *server_key, uint8_t *plain)
{
    return weir_xaead_open(server_key, core + 8, core, 8, core + 32, WEIR_TOKEN_PRIVATE, core + 32 + WEIR_TOKEN_PRIVATE,
                           plain);
}

void weir_hs_key(const uint8_t *token_key, const uint8_t *salt, const uint8_t *cookie, uint8_t *out)
{
    static const uint8_t none[16] = {0};
    weir_hchacha20(token_key, salt, out);
    weir_hchacha20(out, cookie ? cookie + WEIR_COOKIE_SIZE - 16 : none, out); /* its tag: no two cookies share one */
}

void weir_hs_nonce(uint8_t *nonce, uint32_t kind, uint64_t seq)
{
    weir_st32(nonce, kind);
    weir_st64(nonce + 4, seq);
}
