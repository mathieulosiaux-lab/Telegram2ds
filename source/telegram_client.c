#include <3ds.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <string.h>

#include "telegram_client.h"

/* Stage 1 connectivity test only: this is not TLS or MTProto. */
#define SOC_BUFFER_SIZE (1 * 1024 * 1024)

static u32 soc_buffer[SOC_BUFFER_SIZE / sizeof(u32)]
    __attribute__((aligned(0x1000)));
static int soc_initialized = 0;
static char status_text[96] = "Reseau : pas encore teste";

tg_status_t tg_client_init(void)
{
    struct hostent *host;
    struct sockaddr_in address;
    int sock;

    if (!soc_initialized)
    {
        if (R_FAILED(socInit(soc_buffer, sizeof(soc_buffer))))
        {
            strcpy(status_text, "Erreur : initialisation Wi-Fi impossible");
            return TG_STATUS_NETWORK_INIT_FAILED;
        }
        soc_initialized = 1;
    }

    host = gethostbyname("telegram.org");
    if (host == NULL || host->h_addr_list == NULL || host->h_addr_list[0] == NULL)
    {
        strcpy(status_text, "Erreur : DNS telegram.org inaccessible");
        return TG_STATUS_DNS_FAILED;
    }

    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0)
    {
        strcpy(status_text, "Erreur : creation socket impossible");
        return TG_STATUS_TCP_FAILED;
    }

    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(443);
    memcpy(&address.sin_addr, host->h_addr_list[0], sizeof(address.sin_addr));

    if (connect(sock, (struct sockaddr *)&address, sizeof(address)) < 0)
    {
        close(sock);
        strcpy(status_text, "Erreur : connexion TCP a telegram.org refusee");
        return TG_STATUS_TCP_FAILED;
    }

    close(sock);
    strcpy(status_text, "Reseau OK : telegram.org port 443 accessible");
    return TG_STATUS_NETWORK_READY;
}

void tg_client_shutdown(void)
{
    if (soc_initialized)
    {
        socExit();
        soc_initialized = 0;
    }
}

const char *tg_client_status_text(void)
{
    return status_text;
}
