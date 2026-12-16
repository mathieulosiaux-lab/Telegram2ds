#ifndef TELEGRAM2DS_MTPROTO_HANDSHAKE_H
#define TELEGRAM2DS_MTPROTO_HANDSHAKE_H

#include <stdint.h>

#define MTPROTO_MAX_RSA_FINGERPRINTS 16

typedef struct
{
    uint8_t nonce[16];
    uint8_t server_nonce[16];
    uint8_t pq_bytes[8];
    unsigned long pq_length;
    uint64_t pq_value;
    uint64_t p;
    uint64_t q;
    uint64_t rsa_fingerprints[MTPROTO_MAX_RSA_FINGERPRINTS];
    unsigned long rsa_fingerprint_count;
} mtproto_res_pq_t;

/* Performs req_pq_multi and returns the validated resPQ parameters. */
int mtproto_req_pq_multi(char *status, unsigned long status_capacity,
                         mtproto_res_pq_t *result);

#endif
