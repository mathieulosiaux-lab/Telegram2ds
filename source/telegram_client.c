#include <3ds.h>
#include <3ds/services/sslc.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <string.h>

#include "telegram_client.h"

#define SOC_BUFFER_SIZE (1 * 1024 * 1024)

static u32 soc_buffer[SOC_BUFFER_SIZE / sizeof(u32)]
    __attribute__((aligned(0x1000)));
static int soc_initialized = 0;
static int sslc_initialized = 0;
static char status_text[112] = "Reseau : pas encore teste";

tg_status_t tg_client_init(void)
{
    struct hostent *host;
    struct sockaddr_in address;
    sslcContext tls_context;
    u32 root_chain = 0;
    int sock = -1;
    Result result;
    tg_status_t status = TG_STATUS_TLS_HANDSHAKE_FAILED;

    memset(&tls_context, 0, sizeof(tls_context));

    if (!soc_initialized)
    {
        result = socInit(soc_buffer, sizeof(soc_buffer));
        if (R_FAILED(result))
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
        strcpy(status_text, "Erreur : connexion TCP a telegram.org refusee");
        status = TG_STATUS_TCP_FAILED;
        goto cleanup;
    }

    if (!sslc_initialized)
    {
        result = sslcInit(0);
        if (R_FAILED(result))
        {
            strcpy(status_text, "Erreur : initialisation du service TLS");
            status = TG_STATUS_TLS_INIT_FAILED;
            goto cleanup;
        }
        sslc_initialized = 1;
    }

    result = sslcCreateRootCertChain(&root_chain);
    if (R_FAILED(result))
    {
        strcpy(status_text, "Erreur : creation du magasin de certificats");
        status = TG_STATUS_TLS_CERT_FAILED;
        goto cleanup;
    }

    /* Add Nintendo OS-provided public root certificates. Verification stays enabled. */
    result = sslcRootCertChainAddDefaultCert(root_chain, SSLC_DefaultRootCert_DigiCert_EV, NULL);
    if (R_SUCCEEDED(result))
        result = sslcRootCertChainAddDefaultCert(root_chain, SSLC_DefaultRootCert_COMODO, NULL);
    if (R_SUCCEEDED(result))
        result = sslcRootCertChainAddDefaultCert(root_chain, SSLC_DefaultRootCert_USERTrust, NULL);
    if (R_SUCCEEDED(result))
        result = sslcRootCertChainAddDefaultCert(root_chain, SSLC_DefaultRootCert_CyberTrust, NULL);

    if (R_FAILED(result))
    {
        strcpy(status_text, "Erreur : certificats racines indisponibles");
        status = TG_STATUS_TLS_CERT_FAILED;
        goto cleanup;
    }

    result = sslcCreateContext(&tls_context, sock, SSLCOPT_Default, "telegram.org");
    if (R_FAILED(result))
    {
        strcpy(status_text, "Erreur : creation du contexte TLS");
        status = TG_STATUS_TLS_INIT_FAILED;
        goto cleanup;
    }

    result = sslcContextSetRootCertChain(&tls_context, root_chain);
    if (R_FAILED(result))
    {
        strcpy(status_text, "Erreur : configuration des certificats TLS");
        status = TG_STATUS_TLS_CERT_FAILED;
        goto cleanup_tls_context;
    }

    result = sslcStartConnection(&tls_context, NULL, NULL);
    if (R_FAILED(result))
    {
        strcpy(status_text, "Echec TLS : certificat ou protocole refuse");
        status = TG_STATUS_TLS_HANDSHAKE_FAILED;
        goto cleanup_tls_context;
    }

    strcpy(status_text, "TLS OK : certificat serveur accepte");
    status = TG_STATUS_TLS_READY;

cleanup_tls_context:
    sslcDestroyContext(&tls_context);
cleanup:
    if (root_chain != 0)
        sslcDestroyRootCertChain(root_chain);
    if (sock >= 0)
        close(sock);

    return status;
}

void tg_client_shutdown(void)
{
    if (sslc_initialized)
    {
        sslcExit();
        sslc_initialized = 0;
    }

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
