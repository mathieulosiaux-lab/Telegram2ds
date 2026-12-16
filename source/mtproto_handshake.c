#include "mtproto_handshake.h"
#include "mtproto_transport.h"

#include <3ds.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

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

static int parse_res_pq(const uint8_t *packet, size_t length,
                        const uint8_t nonce[16], char *status,
                        unsigned long status_capacity)
{
    const uint8_t *body;
    size_t body_length;
    size_t pos;
    size_t pq_length;
    uint8_t pq_prefix;

    /* Unencrypted MTProto envelope: auth_key_id, msg_id, msg_length. */
    if (length < 40 || get_u32_le(packet + 16) != length - 20) {
        snprintf(status, status_capacity, "Reponse MTProto mal formee");
        return -1;
    }
    if (memcmp(packet, "\0\0\0\0\0\0\0\0", 8) != 0) {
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

    /* resPQ: constructor, nonce[16], server_nonce[16], pq:bytes, vector<long> */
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

    snprintf(status, status_capacity,
             "MTProto OK : resPQ recu, nonce valide, pq=%lu octets",
             (unsigned long)pq_length);
    return 0;
}

int mtproto_req_pq_multi(char *status, unsigned long status_capacity)
{
    static u32 soc_buffer[256 * 1024 / sizeof(u32)] __attribute__((aligned(0x1000)));
    static int soc_ready = 0;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context rng;
    const char *personalization = "Telegram2DS req_pq_multi";
    struct sockaddr_in address;
    struct timeval timeout;
    uint8_t request[48];
    uint8_t response[RESPONSE_CAPACITY];
    uint8_t nonce[16];
    uint8_t random_id[8];
    size_t response_length = 0;
    int fd = -1;
    int ret = -1;
    int r;

    if (!status || status_capacity == 0) return -1;
    snprintf(status, status_capacity, "Initialisation MTProto...");

    if (!soc_ready) {
        Result sr = socInit(soc_buffer, sizeof(soc_buffer));
        if (R_FAILED(sr)) {
            snprintf(status, status_capacity, "Wi-Fi indisponible (0x%08lX)", (unsigned long)sr);
            return -1;
        }
        soc_ready = 1;
    }

    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&rng);
    r = mbedtls_ctr_drbg_seed(&rng, mbedtls_entropy_func, &entropy,
                              (const unsigned char *)personalization,
                              strlen(personalization));
    if (r != 0) {
        snprintf(status, status_capacity, "Generateur aleatoire indisponible");
        goto cleanup;
    }
    if (mbedtls_ctr_drbg_random(&rng, nonce, sizeof(nonce)) != 0 ||
        mbedtls_ctr_drbg_random(&rng, random_id, sizeof(random_id)) != 0) {
        snprintf(status, status_capacity, "Generation du nonce impossible");
        goto cleanup;
    }

    memset(request, 0, sizeof(request));
    /* auth_key_id remains zero for the initial unencrypted handshake. */
    put_u64_le(request + 8, ((uint64_t)random_id[0] |
                 ((uint64_t)random_id[1] << 8) |
                 ((uint64_t)random_id[2] << 16) |
                 ((uint64_t)random_id[3] << 24) |
                 ((uint64_t)random_id[4] << 32) |
                 ((uint64_t)random_id[5] << 40) |
                 ((uint64_t)random_id[6] << 48) |
                 ((uint64_t)random_id[7] << 56)) & ~((uint64_t)3));
    put_u32_le(request + 16, 28);
    put_u32_le(request + 20, REQ_PQ_MULTI);
    memcpy(request + 24, nonce, sizeof(nonce));

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        snprintf(status, status_capacity, "Creation socket MTProto impossible");
        goto cleanup;
    }
    timeout.tv_sec = 15;
    timeout.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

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

    ret = parse_res_pq(response, response_length, nonce, status, status_capacity);

cleanup:
    if (fd >= 0) close(fd);
    mbedtls_ctr_drbg_free(&rng);
    mbedtls_entropy_free(&entropy);
    return ret;
}
