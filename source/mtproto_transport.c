#include "mtproto_transport.h"

#include <sys/socket.h>
#include <errno.h>

#define ABRIDGED_MARKER 0xEF
#define ABRIDGED_EXTENDED 0x7F
#define ABRIDGED_MAX_WORDS 0xFFFFFFu

static int send_all(int fd, const uint8_t *data, size_t length)
{
    size_t sent = 0;
    while (sent < length) {
        int n = (int)send(fd, data + sent, length - sent, 0);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int receive_all(int fd, uint8_t *data, size_t length)
{
    size_t got = 0;
    while (got < length) {
        int n = (int)recv(fd, data + got, length - got, 0);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

int mtproto_abridged_start(int socket_fd)
{
    const uint8_t marker = ABRIDGED_MARKER;
    return send_all(socket_fd, &marker, 1);
}

int mtproto_abridged_send(int socket_fd, const uint8_t *payload, size_t length)
{
    uint8_t header[4];
    size_t header_length;
    size_t words;

    if (payload == NULL || length == 0 || (length & 3u) != 0)
        return -1;

    words = length / 4u;
    if (words < 0x7Fu) {
        header[0] = (uint8_t)words;
        header_length = 1;
    } else {
        if (words > ABRIDGED_MAX_WORDS) return -1;
        header[0] = ABRIDGED_EXTENDED;
        header[1] = (uint8_t)(words & 0xFFu);
        header[2] = (uint8_t)((words >> 8) & 0xFFu);
        header[3] = (uint8_t)((words >> 16) & 0xFFu);
        header_length = 4;
    }

    if (send_all(socket_fd, header, header_length) != 0) return -1;
    return send_all(socket_fd, payload, length);
}

int mtproto_abridged_receive(int socket_fd, uint8_t *payload,
                             size_t capacity, size_t *received_length)
{
    uint8_t first;
    uint8_t rest[3];
    size_t words;
    size_t length;

    if (payload == NULL || received_length == NULL) return -1;
    *received_length = 0;

    if (receive_all(socket_fd, &first, 1) != 0) return -1;
    if (first == ABRIDGED_EXTENDED) {
        if (receive_all(socket_fd, rest, sizeof(rest)) != 0) return -1;
        words = (size_t)rest[0] |
                ((size_t)rest[1] << 8) |
                ((size_t)rest[2] << 16);
    } else {
        words = first;
    }

    if (words == 0 || words > (SIZE_MAX / 4u)) return -1;
    length = words * 4u;
    if (length > capacity) return -2;
    if (receive_all(socket_fd, payload, length) != 0) return -1;

    *received_length = length;
    return 0;
}
