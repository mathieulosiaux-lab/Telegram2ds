#include "mtproto_handshake.h"
#include "mtproto_transport.h"

#include <3ds.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>

#define TG_DC2_IP "149.154.167.51"
#define TG_DC_PORT 443
#define REQ_PQ_MULTI 0xbe7e8ef1u
#define RES_PQ       0x05162463u
#define RESPONSE_CAPACITY 4096u

static void put_u32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint32_t get_u32_le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put_u64_le(uint8_t *p, uint64_t v)
{
    unsigned i;
    for (i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (i * 8));
}

static uint64_t read_be_u64(const uint8_t *p, size_t n)
{
    uint64_t value = 0;
    size_t i;
    for (i = 0; i < n; ++i) value = (value << 8) | p[i];
    return value;
}

static uint64_t gcd_u64(uint64_t a, uint64_t b)
{
    while (b) {
        uint64_t t = a % b;
        a = b;
        b = t;
    }
    return a;
}

/* Overflow-safe modular arithmetic for the 64-bit pq factorization. */
static uint64_t add_mod_u64(uint64_t a, uint64_t b, uint64_t mod)
{
    return a >= mod - b ? a - (mod - b) : a + b;
}

static uint64_t mul_mod_u64(uint64_t a, uint64_t b, uint64_t mod)
{
    uint64_t result = 0;
    a %= mod;
    while (b) {
        if (b & 1) result = add_mod_u64(result, a, mod);
        b >>= 1;
        if (b) a = add_mod_u64(a, a, mod);
    }
    return result;
}

static uint64_t rho_step(uint64_t x, uint64_t c, uint64_t n)
{
    return add_mod_u64(mul_mod_u64(x, x, n), c, n);
}

static uint64_t pollard_rho(uint64_t n)
{
    uint64_t c;
    if ((n & 1) == 0) return 2;
    for (c = 1; c < 32; ++c) {
        uint64_t x = 2 + c, y = x, divisor = 1;
        unsigned long iterations = 0;
        while (divisor == 1 && iterations++ < 250000UL) {
            uint64_t difference;
            x = rho_step(x, c, n);
            y = rho_step(rho_step(y, c, n), c, n);
            difference = x > y ? x - y : y - x;
            divisor = gcd_u64(difference, n);
        }
        if (divisor > 1 && divisor < n) return divisor;
    }
    return 0;
}

static int parse_res_pq(const uint8_t *packet, size_t length,
                        const uint8_t nonce[16], char *status,
                        unsigned long status_capacity, mtproto_res_pq_t *result)
{
    const uint8_t *body;
    size_t body_length, pos, pq_length, i;
    uint8_t pq_prefix;
    uint64_t pq_value, factor_a, factor_b;
    uint32_t vector_constructor, fingerprint_count;

    /* Unencrypted MTProto envelope: auth_key_id, msg_id, msg_length. */
    if (length < 40 || get_u32_le(packet + 16) != length - 20) {
        snprintf(status, status_capacity, "Reponse MTProto mal formee");
        return -1;
    }
    if (memcmp(packet, "\\0\\0\\0\\0\\0\\0\\0\\0", 8) != 0) {
        snprintf(status, status_capacity, "auth_key_id inattendu");
        return -1;
    }

    body = packet + 20;
    body_length = length - 20;
    if (body_length < 36 || get_u32_le(body) != RES_PQ) {
        snprintf(status, status_capacity, "Le serveur n'a pas repondu resPQ");
        return -1;
    }
    if (memcmp(body + 4, nonce, 16) != 0) {
        snprintf(status, status_capacity, "Nonce resPQ incorrect");
        return -1;
    }

    /* resPQ: constructor, nonce[16], server_nonce[16], pq:bytes, vector<long>. */
    pos = 36;
    if (pos >= body_length) {
        snprintf(status, status_capacity, "Champ pq absent");
        return -1;
    }
    pq_prefix = body[pos++];
    if (pq_prefix == 254) {
        if (pos + 3 > body_length) {
            snprintf(status, status_capacity, "Longueur pq invalide");
            return -1;
        }
        pq_length = (size_t)body[pos] |
                    ((size_t)body[pos + 1] << 8) |
                    ((size_t)body[pos + 2] << 16);
        pos += 3;
    } else if (pq_prefix < 254) {
        pq_length = pq_prefix;
    } else {
        snprintf(status, status_capacity, "Encodage TL pq invalide");
        return -1;
    }
    if (pq_length == 0 || pq_length > 8 || pos + pq_length > body_length) {
        snprintf(status, status_capacity, "Taille pq invalide");
        return -1;
    }

    pq_value = read_be_u64(body + pos, pq_length);
    if (result) {
        memcpy(result->nonce, nonce, 16);
        memcpy(result->server_nonce, body + 20, 16);
        memset(result->pq_bytes, 0, sizeof(result->pq_bytes));
        memcpy(result->pq_bytes + (8 - pq_length), body + pos, pq_length);
        result->pq_length = (unsigned long)pq_length;
        result->pq_value = pq_value;
    }
    pos += pq_length;
    /* TL bytes are padded to a four-byte boundary. */
    if (pq_prefix < 254) pos += (4 - ((1 + pq_length) & 3)) & 3;
    else pos += (4 - ((4 + pq_length) & 3)) & 3;
    if (pos + 8 > body_length) {
        snprintf(status, status_capacity, "Vecteur RSA absent");
        return -1;
    }

    vector_constructor = get_u32_le(body + pos);
    fingerprint_count = get_u32_le(body + pos + 4);
    pos += 8;
    if (vector_constructor != 0x1cb5c415u ||
        fingerprint_count == 0 || fingerprint_count > 16 ||
        pos + ((size_t)fingerprint_count * 8) > body_length) {
        snprintf(status, status_capacity, "Vecteur fingerprints invalide");
        return -1;
    }

    /* Validate and consume every advertised RSA fingerprint. */
    for (i = 0; i < fingerprint_count; ++i) {
        uint64_t fingerprint = 0;
        unsigned j;
        for (j = 0; j < 8; ++j)
            fingerprint |= (uint64_t)body[pos + i * 8 + j] << (j * 8);
        if (result) result->rsa_fingerprints[i] = fingerprint;
    }
    if (result) result->rsa_fingerprint_count = (unsigned long)fingerprint_count;

    if (pq_value < 4) {
        snprintf(status, status_capacity, "Valeur pq invalide");
        return -1;
    }
    factor_a = pollard_rho(pq_value);
    if (factor_a == 0 || factor_a == pq_value || pq_value % factor_a != 0) {
        snprintf(status, status_capacity,
                 "resPQ valide ; factorisation pq non trouvee");
        return -1;
    }
    factor_b = pq_value / factor_a;
    if (factor_a > factor_b) {
        uint64_t swap = factor_a;
        factor_a = factor_b;
        factor_b = swap;
    }

    if (result) { result->p = factor_a; result->q = factor_b; }
    snprintf(status, status_capacity,
             "resPQ OK ; pq=%lu octets ; %lu fingerprints ; p et q factorises",
             (unsigned long)pq_length, (unsigned long)fingerprint_count);
    (void)body; /* server_nonce is present at body+20; retained for next DH step. */
    return 0;
}

int mtproto_req_pq_multi(char *status, unsigned long status_capacity,
                         mtproto_res_pq_t *result)
{
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context rng;
    const char *personalization = "Telegram2DS req_pq_multi";
    struct sockaddr_in address;
    uint8_t request[40];
    uint8_t response[RESPONSE_CAPACITY];
    uint8_t nonce[16];
    uint64_t message_id;
    size_t response_length = 0;
    int fd = -1;
    int ret = -1;
    int r;

    if (!status || status_capacity == 0 || !result) return -1;
    memset(result, 0, sizeof(*result));
    snprintf(status, status_capacity, "Initialisation MTProto...");

    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&rng);
    r = mbedtls_ctr_drbg_seed(&rng, mbedtls_entropy_func, &entropy,
                              (const unsigned char *)personalization,
                              strlen(personalization));
    if (r != 0) {
        snprintf(status, status_capacity, "Generateur aleatoire indisponible");
        goto cleanup;
    }
    if (mbedtls_ctr_drbg_random(&rng, nonce, sizeof(nonce)) != 0) {
        snprintf(status, status_capacity, "Generation du nonce impossible");
        goto cleanup;
    }

    memset(request, 0, sizeof(request));
    /* auth_key_id remains zero for the initial unencrypted handshake. */
    message_id = ((uint64_t)time(NULL) << 32) & ~((uint64_t)3);
    put_u64_le(request + 8, message_id);
    put_u32_le(request + 16, 20);
    put_u32_le(request + 20, REQ_PQ_MULTI);
    memcpy(request + 24, nonce, sizeof(nonce));

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        snprintf(status, status_capacity, "Creation socket MTProto impossible");
        goto cleanup;
    }
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(TG_DC_PORT);
    if (inet_pton(AF_INET, TG_DC2_IP, &address.sin_addr) != 1 ||
        connect(fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
        snprintf(status, status_capacity, "Connexion au DC2 Telegram impossible");
        goto cleanup;
    }
    if (mtproto_abridged_start(fd) != 0 ||
        mtproto_abridged_send(fd, request, sizeof(request)) != 0) {
        snprintf(status, status_capacity, "Envoi req_pq_multi impossible");
        goto cleanup;
    }
    if (mtproto_abridged_receive(fd, response, sizeof(response),
                                 &response_length) != 0) {
        snprintf(status, status_capacity, "Aucune reponse MTProto du DC2");
        goto cleanup;
    }

    ret = parse_res_pq(response, response_length, nonce, status, status_capacity, result);

cleanup:
    if (fd >= 0) close(fd);
    mbedtls_ctr_drbg_free(&rng);
    mbedtls_entropy_free(&entropy);
    return ret;
}
