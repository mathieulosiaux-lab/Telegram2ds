#include <3ds.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>

#include <mbedtls/ssl.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>

#include "telegram_client.h"
#include "ca_bundle.h"
#include "telegram_api_config.h"

#define SOC_BUFFER_SIZE (1 * 1024 * 1024)

static u32 soc_buffer[SOC_BUFFER_SIZE / sizeof(u32)] __attribute__((aligned(0x1000)));
static int soc_initialized = 0;
static char status_text[160] = "Reseau : pas encore teste";

static int socket_send(void *ctx, const unsigned char *buf, size_t len)
{
    int fd = *(int *)ctx;
    int n = send(fd, buf, len, 0);
    return n >= 0 ? n : MBEDTLS_ERR_NET_SEND_FAILED;
}

static int socket_recv(void *ctx, unsigned char *buf, size_t len)
{
    int fd = *(int *)ctx;
    int n = recv(fd, buf, len, 0);
    if (n > 0) return n;
    if (n == 0) return MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY;
    return MBEDTLS_ERR_NET_RECV_FAILED;
}

static void set_mbedtls_error(const char *stage, int error)
{
    char detail[80];
    mbedtls_strerror(error, detail, sizeof(detail));
    snprintf(status_text, sizeof(status_text), "%s: %s (%d)", stage, detail, error);
}

tg_status_t tg_client_init(void)
{
    struct hostent *host;
    struct sockaddr_in address;
    int sock = -1;
    int ret;
    tg_status_t status = TG_STATUS_TLS_HANDSHAKE_FAILED;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    mbedtls_x509_crt cacert;
    const char *pers = "Telegram2DS";

    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&ctr_drbg);
    mbedtls_x509_crt_init(&cacert);

    if (!soc_initialized) {
        Result r = socInit(soc_buffer, sizeof(soc_buffer));
        if (R_FAILED(r)) {
            snprintf(status_text, sizeof(status_text), "Initialisation Wi-Fi impossible: 0x%08lX", (unsigned long)r);
            status = TG_STATUS_NETWORK_INIT_FAILED;
            goto cleanup;
        }
        soc_initialized = 1;
    }

    host = gethostbyname("telegram.org");
    if (!host || !host->h_addr_list || !host->h_addr_list[0]) {
        strcpy(status_text, "DNS telegram.org inaccessible");
        status = TG_STATUS_DNS_FAILED;
        goto cleanup;
    }

    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        strcpy(status_text, "Creation socket impossible");
        status = TG_STATUS_TCP_FAILED;
        goto cleanup;
    }

    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(443);
    memcpy(&address.sin_addr, host->h_addr_list[0], sizeof(address.sin_addr));

    if (connect(sock, (struct sockaddr *)&address, sizeof(address)) < 0) {
        strcpy(status_text, "Connexion TCP a telegram.org refusee");
        status = TG_STATUS_TCP_FAILED;
        goto cleanup;
    }

    ret = mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy,
                                (const unsigned char *)pers, strlen(pers));
    if (ret != 0) {
        set_mbedtls_error("Initialisation aleatoire", ret);
        status = TG_STATUS_TLS_INIT_FAILED;
        goto cleanup;
    }

    ret = mbedtls_x509_crt_parse(&cacert, telegram2ds_ca_bundle, sizeof(telegram2ds_ca_bundle));
    if (ret < 0) {
        set_mbedtls_error("Chargement des certificats racines", ret);
        status = TG_STATUS_TLS_CERT_FAILED;
        goto cleanup;
    }

    ret = mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                      MBEDTLS_SSL_TRANSPORT_STREAM,
                                      MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret != 0) {
        set_mbedtls_error("Configuration TLS", ret);
        status = TG_STATUS_TLS_INIT_FAILED;
        goto cleanup;
    }

    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&conf, &cacert, NULL);
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &ctr_drbg);

    ret = mbedtls_ssl_setup(&ssl, &conf);
    if (ret != 0) {
        set_mbedtls_error("Preparation TLS", ret);
        status = TG_STATUS_TLS_INIT_FAILED;
        goto cleanup;
    }

    ret = mbedtls_ssl_set_hostname(&ssl, "telegram.org");
    if (ret != 0) {
        set_mbedtls_error("Verification du nom serveur", ret);
        status = TG_STATUS_TLS_INIT_FAILED;
        goto cleanup;
    }

    mbedtls_ssl_set_bio(&ssl, &sock, socket_send, socket_recv, NULL);
    do {
        ret = mbedtls_ssl_handshake(&ssl);
    } while (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE);

    if (ret != 0) {
        set_mbedtls_error("Negociation TLS mbedTLS refusee", ret);
        status = TG_STATUS_TLS_HANDSHAKE_FAILED;
        goto cleanup;
    }

    if (mbedtls_ssl_get_verify_result(&ssl) != 0) {
        unsigned int flags = mbedtls_ssl_get_verify_result(&ssl);
        snprintf(status_text, sizeof(status_text), "Certificat serveur refuse (flags=0x%X)", flags);
        status = TG_STATUS_TLS_CERT_FAILED;
        goto cleanup;
    }

    strcpy(status_text, "TLS mbedTLS OK : certificat serveur verifie");
    status = TG_STATUS_TLS_READY;

cleanup:
    if (sock >= 0) close(sock);
    mbedtls_x509_crt_free(&cacert);
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_ctr_drbg_free(&ctr_drbg);
    mbedtls_entropy_free(&entropy);
    return status;
}

void tg_client_shutdown(void)
{
    if (soc_initialized) {
        socExit();
        soc_initialized = 0;
    }
}

int tg_api_is_configured(void)
{
    return TG_API_ID > 0 && TG_API_HASH[0] != '\0';
}

const char *tg_client_status_text(void)
{
    return status_text;
}
