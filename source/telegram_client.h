#ifndef TELEGRAM_CLIENT_H
#define TELEGRAM_CLIENT_H

typedef enum
{
    TG_STATUS_NOT_IMPLEMENTED = 0,
    TG_STATUS_NETWORK_READY,
    TG_STATUS_NETWORK_INIT_FAILED,
    TG_STATUS_DNS_FAILED,
    TG_STATUS_TCP_FAILED
} tg_status_t;

/* Tests 3DS network, DNS and TCP access to telegram.org:443 only. */
tg_status_t tg_client_init(void);
void tg_client_shutdown(void);
const char *tg_client_status_text(void);

#endif
