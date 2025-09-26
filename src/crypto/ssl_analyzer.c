#include "../../include/crypto/ssl_analyzer.h"
#include "../../include/network/network.h"

ssl_protocol_t supported_protocols[] = {
    {"SSLv2", 0x0002, "SSL 2.0"},
    {"SSLv3", 0x0300, "SSL 3.0"},
    {"TLSv1.0", 0x0301, "TLS 1.0"},
    {"TLSv1.1", 0x0302, "TLS 1.1"},
    {"TLSv1.2", 0x0303, "TLS 1.2"},
    {"TLSv1.3", 0x0304, "TLS 1.3"}
};

int protocol_count = sizeof(supported_protocols) / sizeof(ssl_protocol_t);

static SSL_CTX *ssl_ctx = NULL;

int init_ssl_scanner(void) {
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();

    ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (!ssl_ctx) {
        return -1;
    }

    SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_options(ssl_ctx, SSL_OP_ALL);

    return 0;
}

void cleanup_ssl_scanner(void) {
    if (ssl_ctx) {
        SSL_CTX_free(ssl_ctx);
    }
    EVP_cleanup();
    ERR_free_strings();
}

int scan_ssl_service(const char *target, int port, ssl_scan_result_t *result) {
    memset(result, 0, sizeof(ssl_scan_result_t));
    strcpy(result->target, target);
    result->port = port;

    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) return -1;

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr(target);

    struct timeval tv = {10, 0};
    setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(sockfd);
        return -1;
    }

    SSL *ssl = SSL_new(ssl_ctx);
    if (!ssl) {
        close(sockfd);
        return -1;
    }

    SSL_set_fd(ssl, sockfd);

    if (SSL_connect(ssl) == 1) {
        result->ssl_supported = 1;

        const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
        if (cipher) {
            strncpy(result->cipher_suites->cipher_suite, SSL_CIPHER_get_name(cipher), 127);
            result->cipher_suites->key_size = SSL_CIPHER_get_bits(cipher, NULL);
        }

        analyze_ssl_certificate(ssl, &result->certificate);
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(sockfd);

    if (result->ssl_supported) {
        enumerate_ssl_protocols(target, port, result->supported_protocols);
        enumerate_ssl_ciphers(target, port, &result->cipher_suites, &result->cipher_count);
        check_ssl_vulnerabilities(target, port, result);
        grade_ssl_security(result);
    }

    return result->ssl_supported ? 0 : -1;
}

int enumerate_ssl_protocols(const char *target, int port, char *protocols) {
    strcpy(protocols, "");

    const SSL_METHOD *methods[] = {
        TLS_client_method(),
        TLS_client_method(),
        TLS_client_method(),
        TLS_client_method()
    };

    const char *method_names[] = {
        "SSLv2/3", "TLSv1.0", "TLSv1.1", "TLSv1.2"
    };

    for (int i = 0; i < 4; i++) {
        SSL_CTX *ctx = SSL_CTX_new(methods[i]);
        if (!ctx) continue;

        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);

        int sockfd = socket(AF_INET, SOCK_STREAM, 0);
        if (sockfd < 0) {
            SSL_CTX_free(ctx);
            continue;
        }

        struct sockaddr_in addr;
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        addr.sin_addr.s_addr = inet_addr(target);

        struct timeval tv = {5, 0};
        setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        if (connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            SSL *ssl = SSL_new(ctx);
            if (ssl) {
                SSL_set_fd(ssl, sockfd);
                if (SSL_connect(ssl) == 1) {
                    if (strlen(protocols) > 0) strcat(protocols, ", ");
                    strcat(protocols, method_names[i]);
                }
                SSL_free(ssl);
            }
        }

        close(sockfd);
        SSL_CTX_free(ctx);
    }

    return strlen(protocols) > 0 ? 0 : -1;
}

int enumerate_ssl_ciphers(const char *target, int port, ssl_cipher_info_t **ciphers, int *count) {
    *ciphers = malloc(256 * sizeof(ssl_cipher_info_t));
    *count = 0;

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return -1;

    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_cipher_list(ctx, "ALL:COMPLEMENTOFALL");

    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        SSL_CTX_free(ctx);
        return -1;
    }

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr(target);

    if (connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        SSL *ssl = SSL_new(ctx);
        if (ssl) {
            SSL_set_fd(ssl, sockfd);
            if (SSL_connect(ssl) == 1) {
                STACK_OF(SSL_CIPHER) *cipher_list = SSL_get_ciphers(ssl);
                int num_ciphers = sk_SSL_CIPHER_num(cipher_list);

                for (int i = 0; i < num_ciphers && *count < 256; i++) {
                    const SSL_CIPHER *cipher = sk_SSL_CIPHER_value(cipher_list, i);
                    ssl_cipher_info_t *cipher_info = &(*ciphers)[*count];

                    strncpy(cipher_info->cipher_suite, SSL_CIPHER_get_name(cipher), 127);
                    cipher_info->key_size = SSL_CIPHER_get_bits(cipher, NULL);

                    char *description = SSL_CIPHER_description(cipher, NULL, 0);
                    if (description) {
                        if (strstr(description, "Kx=")) {
                            sscanf(strstr(description, "Kx=") + 3, "%63s", cipher_info->key_exchange);
                        }
                        if (strstr(description, "Au=")) {
                            sscanf(strstr(description, "Au=") + 3, "%63s", cipher_info->authentication);
                        }
                        if (strstr(description, "Enc=")) {
                            sscanf(strstr(description, "Enc=") + 4, "%63s", cipher_info->encryption);
                        }
                        if (strstr(description, "Mac=")) {
                            sscanf(strstr(description, "Mac=") + 4, "%31s", cipher_info->mac);
                        }
                        free(description);
                    }

                    (*count)++;
                }
            }
            SSL_free(ssl);
        }
    }

    close(sockfd);
    SSL_CTX_free(ctx);

    return *count > 0 ? 0 : -1;
}

int analyze_ssl_certificate(SSL *ssl, ssl_certificate_t *cert) {
    X509 *x509_cert = SSL_get_peer_certificate(ssl);
    if (!x509_cert) return -1;

    X509_NAME *subject = X509_get_subject_name(x509_cert);
    X509_NAME *issuer = X509_get_issuer_name(x509_cert);

    char *subject_str = X509_NAME_oneline(subject, NULL, 0);
    char *issuer_str = X509_NAME_oneline(issuer, NULL, 0);

    if (subject_str) {
        strncpy(cert->subject, subject_str, 511);
        free(subject_str);
    }

    if (issuer_str) {
        strncpy(cert->issuer, issuer_str, 511);
        free(issuer_str);
    }

    ASN1_INTEGER *serial = X509_get_serialNumber(x509_cert);
    if (serial) {
        BIGNUM *bn = ASN1_INTEGER_to_BN(serial, NULL);
        if (bn) {
            char *serial_str = BN_bn2hex(bn);
            if (serial_str) {
                strncpy(cert->serial_number, serial_str, 63);
                free(serial_str);
            }
            BN_free(bn);
        }
    }

    const ASN1_TIME *not_before = X509_get0_notBefore(x509_cert);
    const ASN1_TIME *not_after = X509_get0_notAfter(x509_cert);

    if (not_before) {
        BIO *bio = BIO_new(BIO_s_mem());
        ASN1_TIME_print(bio, not_before);
        int len = BIO_read(bio, cert->not_before, 31);
        cert->not_before[len] = '\0';
        BIO_free(bio);
    }

    if (not_after) {
        BIO *bio = BIO_new(BIO_s_mem());
        ASN1_TIME_print(bio, not_after);
        int len = BIO_read(bio, cert->not_after, 31);
        cert->not_after[len] = '\0';
        BIO_free(bio);
    }

    unsigned char fingerprint[EVP_MAX_MD_SIZE];
    unsigned int fingerprint_len;

    if (X509_digest(x509_cert, EVP_sha1(), fingerprint, &fingerprint_len)) {
        for (unsigned int i = 0; i < fingerprint_len; i++) {
            sprintf(cert->fingerprint_sha1 + (i * 2), "%02x", fingerprint[i]);
        }
    }

    if (X509_digest(x509_cert, EVP_sha256(), fingerprint, &fingerprint_len)) {
        for (unsigned int i = 0; i < fingerprint_len; i++) {
            sprintf(cert->fingerprint_sha256 + (i * 2), "%02x", fingerprint[i]);
        }
    }

    EVP_PKEY *pkey = X509_get_pubkey(x509_cert);
    if (pkey) {
        cert->public_key_size = EVP_PKEY_bits(pkey);

        int key_type = EVP_PKEY_base_id(pkey);
        switch (key_type) {
            case EVP_PKEY_RSA:
                strcpy(cert->public_key_algorithm, "RSA");
                break;
            case EVP_PKEY_DSA:
                strcpy(cert->public_key_algorithm, "DSA");
                break;
            case EVP_PKEY_EC:
                strcpy(cert->public_key_algorithm, "ECDSA");
                break;
            default:
                strcpy(cert->public_key_algorithm, "Unknown");
        }

        EVP_PKEY_free(pkey);
    }

    cert->is_self_signed = (X509_check_issued(x509_cert, x509_cert) == X509_V_OK);

    time_t now = time(NULL);
    if (X509_cmp_time(not_after, &now) < 0) {
        cert->is_expired = 1;
        cert->days_until_expiry = -1;
    } else {
        cert->is_expired = 0;
        cert->days_until_expiry = (X509_cmp_time(not_after, &now)) / (24 * 3600);
    }

    X509_free(x509_cert);
    return 0;
}

int check_ssl_vulnerabilities(const char *target, int port, ssl_scan_result_t *result) {
    result->vulnerable_to_heartbleed = test_heartbleed(target, port);
    result->vulnerable_to_poodle = test_poodle(target, port);
    result->vulnerable_to_beast = test_beast(target, port);
    result->vulnerable_to_crime = test_crime(target, port);
    result->vulnerable_to_freak = test_freak(target, port);
    result->vulnerable_to_logjam = test_logjam(target, port);
    result->vulnerable_to_drown = test_drown(target, port);

    result->certificate_transparency = check_certificate_transparency(target, port);
    result->hsts_enabled = check_hsts(target, port);
    result->hpkp_enabled = check_hpkp(target, port);

    return 0;
}

int test_heartbleed(const char *target, int port) {
    unsigned char heartbeat_request[] = {
        0x18, 0x03, 0x02, 0x00, 0x03, 0x01, 0x40, 0x00
    };

    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) return 0;

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr(target);

    if (connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(sockfd);
        return 0;
    }

    send(sockfd, heartbeat_request, sizeof(heartbeat_request), 0);

    char response[1024];
    struct timeval tv = {2, 0};
    setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    int bytes = recv(sockfd, response, sizeof(response), 0);
    close(sockfd);

    return (bytes > 0 && response[0] == 0x18) ? 1 : 0;
}

int test_poodle(const char *target, int port) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return 0;

    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);

    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        SSL_CTX_free(ctx);
        return 0;
    }

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr(target);

    int vulnerable = 0;
    if (connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        SSL *ssl = SSL_new(ctx);
        if (ssl) {
            SSL_set_fd(ssl, sockfd);
            if (SSL_connect(ssl) == 1) {
                const char *version = SSL_get_version(ssl);
                if (version && strstr(version, "SSLv3")) {
                    vulnerable = 1;
                }
            }
            SSL_free(ssl);
        }
    }

    close(sockfd);
    SSL_CTX_free(ctx);
    return vulnerable;
}

int test_beast(const char *target, int port) {
    char protocols[512];
    int result = enumerate_ssl_protocols(target, port, protocols);
    return (result == 0 && strstr(protocols, "TLSv1.0")) ? 1 : 0;
}

int test_crime(const char *target, int port) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return 0;

    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION);

    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        SSL_CTX_free(ctx);
        return 0;
    }

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr(target);

    int vulnerable = 0;
    if (connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        SSL *ssl = SSL_new(ctx);
        if (ssl) {
            SSL_set_fd(ssl, sockfd);
            if (SSL_connect(ssl) == 1) {
                vulnerable = (SSL_get_current_compression(ssl) != NULL) ? 1 : 0;
            }
            SSL_free(ssl);
        }
    }

    close(sockfd);
    SSL_CTX_free(ctx);
    return vulnerable;
}

int test_freak(const char *target, int port) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return 0;

    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_cipher_list(ctx, "EXPORT");

    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        SSL_CTX_free(ctx);
        return 0;
    }

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr(target);

    int vulnerable = 0;
    if (connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        SSL *ssl = SSL_new(ctx);
        if (ssl) {
            SSL_set_fd(ssl, sockfd);
            if (SSL_connect(ssl) == 1) {
                const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
                if (cipher && strstr(SSL_CIPHER_get_name(cipher), "EXP")) {
                    vulnerable = 1;
                }
            }
            SSL_free(ssl);
        }
    }

    close(sockfd);
    SSL_CTX_free(ctx);
    return vulnerable;
}

int test_logjam(const char *target, int port) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return 0;

    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_cipher_list(ctx, "DHE");

    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        SSL_CTX_free(ctx);
        return 0;
    }

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr(target);

    int vulnerable = 0;
    if (connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        SSL *ssl = SSL_new(ctx);
        if (ssl) {
            SSL_set_fd(ssl, sockfd);
            if (SSL_connect(ssl) == 1) {
                const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
                if (cipher) {
                    int bits = SSL_CIPHER_get_bits(cipher, NULL);
                    if (bits <= 512) vulnerable = 1;
                }
            }
            SSL_free(ssl);
        }
    }

    close(sockfd);
    SSL_CTX_free(ctx);
    return vulnerable;
}

int test_drown(const char *target, int port) {
    return test_poodle(target, port);
}

int check_certificate_transparency(const char *target, int port) {
    (void)target; (void)port; 
    return 0;
}

int check_hsts(const char *target, int port) {
    char response[4096];
    char request[1024];
    snprintf(request, sizeof(request),
        "HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target);

    if (advanced_banner_grab(target, port, response, sizeof(response), request) == 0) {
        return strstr(response, "Strict-Transport-Security") ? 1 : 0;
    }
    return 0;
}

int check_hpkp(const char *target, int port) {
    char response[4096];
    char request[1024];
    snprintf(request, sizeof(request),
        "HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target);

    if (advanced_banner_grab(target, port, response, sizeof(response), request) == 0) {
        return strstr(response, "Public-Key-Pins") ? 1 : 0;
    }
    return 0;
}

int grade_ssl_security(ssl_scan_result_t *result) {
    int score = 100;

    if (result->vulnerable_to_heartbleed) score -= 40;
    if (result->vulnerable_to_poodle) score -= 30;
    if (result->vulnerable_to_beast) score -= 20;
    if (result->vulnerable_to_crime) score -= 15;
    if (result->vulnerable_to_freak) score -= 25;
    if (result->vulnerable_to_logjam) score -= 25;
    if (result->vulnerable_to_drown) score -= 35;

    if (result->certificate.is_self_signed) score -= 20;
    if (result->certificate.is_expired) score -= 50;
    if (result->certificate.public_key_size < 2048) score -= 30;

    if (!result->hsts_enabled) score -= 10;

    if (strstr(result->supported_protocols, "SSLv2") ||
        strstr(result->supported_protocols, "SSLv3")) score -= 40;

    if (score >= 90) strcpy(result->security_grade, "A+");
    else if (score >= 80) strcpy(result->security_grade, "A");
    else if (score >= 70) strcpy(result->security_grade, "B");
    else if (score >= 60) strcpy(result->security_grade, "C");
    else if (score >= 50) strcpy(result->security_grade, "D");
    else strcpy(result->security_grade, "F");

    return score;
}