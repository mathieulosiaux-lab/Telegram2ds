#ifndef TELEGRAM_CLIENT_H
#define TELEGRAM_CLIENT_H

/*
 * Telegram2DS direct-client scaffold.
 *
 * This module is not connected to Telegram yet. It defines the boundary
 * between the Nintendo 3DS user interface and the future MTProto transport.
 */

typedef enum
{
    TG_STATUS_NOT_IMPLEMENTED = 0,
    TG_STATUS_READY
} tg_status_t;

/* Initialize the future direct Telegram client. */
tg_status_t tg_client_init(void);

/* Release resources owned by the Telegram client. */
void tg_client_shutdown(void);

/* Human-readable status for the user interface. */
const char *tg_client_status_text(void);

#endif
