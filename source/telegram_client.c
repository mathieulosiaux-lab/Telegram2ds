#include "telegram_client.h"

/*
 * Direct MTProto is not implemented yet.
 *
 * Planned implementation stages:
 * 1. Initialize the 3DS network service (soc:U) and verify TCP connectivity.
 * 2. Implement MTProto abridged transport and message framing.
 * 3. Implement Telegram authorization-key negotiation and encrypted sessions.
 * 4. Add account login, dialogs, contacts, and message history.
 *
 * Do not put api_hash, phone numbers, login codes, or session keys in this
 * source file or commit them to the public repository.
 */

tg_status_t tg_client_init(void)
{
    return TG_STATUS_NOT_IMPLEMENTED;
}

void tg_client_shutdown(void)
{
    /* No network resources are allocated in this scaffold. */
}

const char *tg_client_status_text(void)
{
    return "Connexion directe Telegram : en developpement";
}
