#ifndef TELEGRAM2DS_MTPROTO_TRANSPORT_H
#define TELEGRAM2DS_MTPROTO_TRANSPORT_H

#include <stddef.h>
#include <stdint.h>

/* MTProto TCP Abridged transport.
 * Call mtproto_abridged_start() once per TCP connection, then send/receive
 * complete MTProto payloads. Payload lengths must be divisible by 4.
 */
int mtproto_abridged_start(int socket_fd);
int mtproto_abridged_send(int socket_fd, const uint8_t *payload, size_t length);
int mtproto_abridged_receive(int socket_fd, uint8_t *payload,
                             size_t capacity, size_t *received_length);

#endif
