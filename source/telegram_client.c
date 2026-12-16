#include <3ds.h>
#include <3ds/services/sslc.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>

#include "telegram_client.h"

#define SOC_BUFFER_SIZE (1 * 1024 * 1024)

static u32 soc_buffer[SOC_BUFFER_SIZE / sizeof(u32)]
    __attribute__((aligned(0x1000)));
static int soc_initialized = 0;
static int sslc_initialized = 0;
static char status_text[160] = "Reseau : pas encore teste";

static void set_tls_error(const char *stage, Result result, int internal)
{
    snprintf(status_text, sizeof(status_text),
             "%s (Result=0x%08lX, interne=%d)",
             stage, (unsigned long)result, internal);
}

tg_status_t tg_client_init(void)
{
    struct hostent *host;
    struct sockaddr_in address;
    sslcContext tls_context;
    u32 root_chain = 0;
    int sock = -1;
    int tls_internal = 0;
    int roots_added = 0;
    Result result;
    tg_status_t status = TG_STATUS_TLS_HANDSHAKE_FAILED;

    memset(&tls_context, 0, sizeof(tls_context));

    if (!soc_initialized)
    {
        result = socInit(soc_buffer, sizeof(soc_buffer));
        if (R_FAILED(result))
        {
            set_tls_error("Initialisation Wi-Fi impossible", result, 0);
            return TG_STATUS_NETWORK_INIT_FAILED;
        }
        soc_initialized = 1;
    }

    host = gethostbyname("telegram.org");
    if (host == NULL || host->h_addr_list == NULL || host->h_addr_list[0] == NULL)
    {
        strcpy(status_text, "DNS telegram.org inaccessible");
        return TG_STATUS_DNS_FAILED;
    }

    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0)
    {
        strcpy(status_text, "Creation socket impossible");
        return TG_STATUS_TCP_FAILED;
    }

    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(443);
    memcpy(&address.sin_addr, host->h_addr_list[0], sizeof(address.sin_addr));

    if (connect(sock, (struct sockaddr *)&address, sizeof(address)) < 0)
    {
        strcpy(status_text, "Connexion TCP a telegram.org refusee");
        status = TG_STATUS_TCP_FAILED;
        goto cleanup;
    }

    if (!sslc_initialized)
    {
        result = sslcInit(0);
        if (R_FAILED(result))
        {
            set_tls_error("Initialisation du service TLS impossible", result, 0);
            status = TG_STATUS_TLS_INIT_FAILED;
            goto cleanup;
        }
        sslc_initialized = 1;
    }

    result = sslcCreateRootCertChain(&root_chain);
    if (R_FAILED(result))
    {
        set_tls_error("Creation du magasin de certificats impossible", result, 0);
        status = TG_STATUS_TLS_CERT_FAILED;
        goto cleanup;
    }

    /*
     * Console root certificates vary by system version. Try each known
     * built-in root independently; do not fail just because one is absent.
     * Certificate verification remains enabled.
     */
    if (R_SUCCEEDED(sslcRootCertChainAddDefaultCert(root_chain, SSLC_DefaultRootCert_DigiCert_EV, NULL))) roots_added++;
    if (R_SUCCEEDED(sslcRootCertChainAddDefaultCert(root_chain, SSLC_DefaultRootCert_COMODO, NULL))) roots_added++;
    if (R_SUCCEEDED(sslcRootCertChainAddDefaultCert(root_chain, SSLC_DefaultRootCert_USERTrust, NULL))) roots_added++;
    if (R_SUCCEEDED(sslcRootCertChainAddDefaultCert(root_chain, SSLC_DefaultRootCert_CyberTrust, NULL))) roots_added++;
    if (R_SUCCEEDED(sslcRootCertChainAddDefaultCert(root_chain, SSLC_DefaultRootCert_AddTrust_External_CA, NULL))) roots_added++;

    if (roots_added == 0)
    {
        strcpy(status_text, "Aucun certificat racine compatible sur la console");
        status = TG_STATUS_TLS_CERT_FAILED;
        goto cleanup;
    }

    result = sslcCreateContext(&tls_context, sock, SSLCOPT_Default, "telegram.org");
    if (R_FAILED(result))
    {
        set_tls_error("Creation du contexte TLS impossible", result, 0);
        status = TG_STATUS_TLS_INIT_FAILED;
        goto cleanup;
    }

    result = sslcContextSetRootCertChain(&tls_context, root_chain);
    if (R_FAILED(result))
    {
        set_tls_error("Configuration des certificats TLS impossible", result, 0);
        status = TG_STATUS_TLS_CERT_FAILED;
        goto cleanup_tls_context;
    }

    result = sslcStartConnection(&tls_context, &tls_internal, NULL);
    if (R_FAILED(result))
    {
        set_tls_error("Negociation TLS refusee", result, tls_internal);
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
