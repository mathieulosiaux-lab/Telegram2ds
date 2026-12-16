#ifndef TELEGRAM2DS_MTPROTO_HANDSHAKE_H
#define TELEGRAM2DS_MTPROTO_HANDSHAKE_H

/* Performs the first unauthenticated MTProto handshake request.
 * Returns 0 only after a valid resPQ carrying our nonce is received.
 */
int mtproto_req_pq_multi(char *status, unsigned long status_capacity);

#endif
