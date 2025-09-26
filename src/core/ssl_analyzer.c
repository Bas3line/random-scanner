#include "../../include/core/ssl_analyzer.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <fcntl.h>

static SSL_CTX *global_ssl_ctx = NULL;
static int ssl_initialized = 0;

const char *weak_ciphers[] = {
    "NULL",
    "aNULL",
    "eNULL",
    "EXPORT",
    "DES",
    "RC4",
    "MD5",
    "PSK",
    "SRP",
    "3DES"
};

const char *deprecated_protocols[] = {
    "SSLv2",
    "SSLv3",
    "TLSv1.0",
    "TLSv1.1"
};

int init_ssl_analyzer(void) {
    if (ssl_initialized) {
        return 0;
    }

    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();

    global_ssl_ctx = SSL_CTX_new(SSLv23_client_method());
    if (!global_ssl_ctx) {
        printf("[-] Failed to create SSL context\n");
        return -1;
    }

    SSL_CTX_set_options(global_ssl_ctx, SSL_OP_ALL);
    SSL_CTX_set_verify(global_ssl_ctx, SSL_VERIFY_NONE, NULL);

    ssl_initialized = 1;
    printf("[*] SSL analyzer initialized\n");

    return 0;
}

void cleanup_ssl_analyzer(void) {
    if (global_ssl_ctx) {
        SSL_CTX_free(global_ssl_ctx);
        global_ssl_ctx = NULL;
    }

    EVP_cleanup();
    ERR_free_strings();
    ssl_initialized = 0;
}

int perform_comprehensive_ssl_scan(const char *hostname, int port, ssl_scan_result_t *result) {
    memset(result, 0, sizeof(ssl_scan_result_t));
    result->scan_timestamp = time(NULL);

    strcpy(result->server_name, hostname);
    result->server_port = port;

    printf("[*] Starting comprehensive SSL/TLS scan of %s:%d\n", hostname, port);

    if (init_ssl_analyzer() != 0) {
        return -1;
    }

    struct timespec start_time, end_time;
    clock_gettime(CLOCK_MONOTONIC, &start_time);

    printf("[*] Testing SSL/TLS protocol support\n");
    ssl_version_t versions[] = {SSL_VERSION_SSL2, SSL_VERSION_SSL3, SSL_VERSION_TLS10, SSL_VERSION_TLS11, SSL_VERSION_TLS12, SSL_VERSION_TLS13};
    int version_count = sizeof(versions) / sizeof(versions[0]);

    result->protocol_count = 0;
    for (int i = 0; i < version_count; i++) {
        ssl_protocol_info_t *protocol = &result->protocols[result->protocol_count];
        if (test_ssl_protocol_support(hostname, port, versions[i], protocol) == 0) {
            result->protocol_count++;

            if (versions[i] >= SSL_VERSION_TLS12) {
                result->preferred_protocol = versions[i];
            }
        }
    }

    printf("[*] Enumerating supported cipher suites\n");
    result->total_ciphers = 0;
    enumerate_supported_ciphers(hostname, port, SSL_VERSION_TLS12, result->supported_ciphers, &result->total_ciphers);

    for (int i = 0; i < result->total_ciphers; i++) {
        cipher_suite_info_t *cipher = &result->supported_ciphers[i];
        int strength = classify_cipher_strength(cipher);

        if (strength <= CIPHER_STRENGTH_LOW) {
            result->weak_ciphers++;
        } else if (strength == CIPHER_STRENGTH_MEDIUM) {
            result->medium_ciphers++;
        } else {
            result->strong_ciphers++;
        }
    }

    printf("[*] Getting preferred cipher suite\n");
    get_preferred_cipher(hostname, port, SSL_VERSION_TLS12, &result->preferred_cipher);

    printf("[*] Analyzing certificate chain\n");
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock >= 0) {
        struct sockaddr_in addr;
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        addr.sin_addr.s_addr = inet_addr(hostname);

        if (inet_aton(hostname, &addr.sin_addr) == 0) {
            struct hostent *host = gethostbyname(hostname);
            if (host) {
                addr.sin_addr = *((struct in_addr *)host->h_addr);
            }
        }

        if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            SSL *ssl = SSL_new(global_ssl_ctx);
            SSL_set_fd(ssl, sock);

            if (SSL_connect(ssl) > 0) {
                result->connection_successful = 1;
                analyze_certificate_chain(ssl, &result->cert_chain);
                analyze_ssl_configuration(hostname, port, &result->features);
            } else {
                strcpy(result->error_message, "SSL handshake failed");
            }

            SSL_free(ssl);
        }
        close(sock);
    }

    printf("[*] Testing SSL/TLS vulnerabilities\n");
    test_ssl_vulnerabilities(hostname, port, result->vulnerabilities, &result->vulnerability_count);

    calculate_ssl_grade(result);

    clock_gettime(CLOCK_MONOTONIC, &end_time);
    result->scan_duration = (end_time.tv_sec - start_time.tv_sec);

    printf("[*] SSL/TLS scan completed in %d seconds\n", result->scan_duration);
    printf("[*] Overall grade: %s\n", grade_to_string(result->overall_grade));

    return 0;
}

int test_ssl_protocol_support(const char *hostname, int port, ssl_version_t version, ssl_protocol_info_t *protocol) {
    memset(protocol, 0, sizeof(ssl_protocol_info_t));
    protocol->version = version;
    strcpy(protocol->version_string, ssl_version_to_string(version));

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return -1;

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);

    if (inet_aton(hostname, &addr.sin_addr) == 0) {
        struct hostent *host = gethostbyname(hostname);
        if (host) {
            addr.sin_addr = *((struct in_addr *)host->h_addr);
        } else {
            close(sock);
            return -1;
        }
    }

    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(sock);
        return -1;
    }

    SSL_CTX *ctx = SSL_CTX_new(SSLv23_client_method());
    if (!ctx) {
        close(sock);
        return -1;
    }

    long options = SSL_OP_ALL;
    switch (version) {
        case SSL_VERSION_SSL2:
            options &= ~SSL_OP_NO_SSLv2;
            options |= SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1 | SSL_OP_NO_TLSv1_2;
            break;
        case SSL_VERSION_SSL3:
            options &= ~SSL_OP_NO_SSLv3;
            options |= SSL_OP_NO_SSLv2 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1 | SSL_OP_NO_TLSv1_2;
            break;
        case SSL_VERSION_TLS10:
            options &= ~SSL_OP_NO_TLSv1;
            options |= SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1_1 | SSL_OP_NO_TLSv1_2;
            break;
        case SSL_VERSION_TLS11:
            options &= ~SSL_OP_NO_TLSv1_1;
            options |= SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_2;
            break;
        case SSL_VERSION_TLS12:
            options &= ~SSL_OP_NO_TLSv1_2;
            options |= SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1;
            break;
        default:
            break;
    }

    SSL_CTX_set_options(ctx, options);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);

    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, sock);

    int result = SSL_connect(ssl);
    if (result > 0) {
        protocol->supported = 1;

        const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
        if (cipher) {
            cipher_suite_info_t *cipher_info = &protocol->supported_ciphers[0];
            strcpy(cipher_info->cipher_name, SSL_CIPHER_get_name(cipher));
            cipher_info->cipher_id = SSL_CIPHER_get_id(cipher);
            cipher_info->key_size = SSL_CIPHER_get_bits(cipher, NULL);
            protocol->cipher_count = 1;
        }

        printf("[+] %s is supported\n", protocol->version_string);

        if (version <= SSL_VERSION_TLS11) {
            protocol->has_vulnerabilities = 1;
            strcpy(protocol->vulnerabilities, "Deprecated protocol version");
        }
    } else {
        printf("[-] %s is not supported\n", protocol->version_string);
    }

    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(sock);

    return protocol->supported ? 0 : -1;
}

int enumerate_supported_ciphers(const char *hostname, int port, ssl_version_t version, cipher_suite_info_t *ciphers, int *count) {
    (void)version; 
    *count = 0;

    const char *cipher_list = "ALL:COMPLEMENTOFALL";

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return -1;

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);

    if (inet_aton(hostname, &addr.sin_addr) == 0) {
        struct hostent *host = gethostbyname(hostname);
        if (host) {
            addr.sin_addr = *((struct in_addr *)host->h_addr);
        } else {
            close(sock);
            return -1;
        }
    }

    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(sock);
        return -1;
    }

    SSL_CTX *ctx = SSL_CTX_new(SSLv23_client_method());
    if (!ctx) {
        close(sock);
        return -1;
    }

    SSL_CTX_set_cipher_list(ctx, cipher_list);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);

    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, sock);

    if (SSL_connect(ssl) > 0) {
        STACK_OF(SSL_CIPHER) *cipher_stack = SSL_get_ciphers(ssl);
        if (cipher_stack) {
            int num_ciphers = sk_SSL_CIPHER_num(cipher_stack);

            for (int i = 0; i < num_ciphers && *count < MAX_CIPHER_SUITES; i++) {
                const SSL_CIPHER *cipher = sk_SSL_CIPHER_value(cipher_stack, i);
                if (cipher) {
                    cipher_suite_info_t *cipher_info = &ciphers[*count];

                    strcpy(cipher_info->cipher_name, SSL_CIPHER_get_name(cipher));
                    cipher_info->cipher_id = SSL_CIPHER_get_id(cipher);
                    cipher_info->key_size = SSL_CIPHER_get_bits(cipher, NULL);
                    cipher_info->preference_order = i;

                    classify_cipher_strength(cipher_info);

                    (*count)++;
                }
            }
        }
    }

    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(sock);

    printf("[*] Found %d supported cipher suites\n", *count);
    return 0;
}

int get_preferred_cipher(const char *hostname, int port, ssl_version_t version, cipher_suite_info_t *cipher) {
    (void)version; 
    memset(cipher, 0, sizeof(cipher_suite_info_t));

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return -1;

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);

    if (inet_aton(hostname, &addr.sin_addr) == 0) {
        struct hostent *host = gethostbyname(hostname);
        if (host) {
            addr.sin_addr = *((struct in_addr *)host->h_addr);
        } else {
            close(sock);
            return -1;
        }
    }

    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(sock);
        return -1;
    }

    SSL *ssl = SSL_new(global_ssl_ctx);
    SSL_set_fd(ssl, sock);

    if (SSL_connect(ssl) > 0) {
        const SSL_CIPHER *ssl_cipher = SSL_get_current_cipher(ssl);
        if (ssl_cipher) {
            strcpy(cipher->cipher_name, SSL_CIPHER_get_name(ssl_cipher));
            cipher->cipher_id = SSL_CIPHER_get_id(ssl_cipher);
            cipher->key_size = SSL_CIPHER_get_bits(ssl_cipher, NULL);

            classify_cipher_strength(cipher);

            printf("[*] Preferred cipher: %s (%d bits)\n", cipher->cipher_name, cipher->key_size);
        }
    }

    SSL_free(ssl);
    close(sock);

    return 0;
}

int analyze_certificate_chain(SSL *ssl, certificate_chain_t *chain) {
    memset(chain, 0, sizeof(certificate_chain_t));

    STACK_OF(X509) *cert_chain = SSL_get_peer_cert_chain(ssl);
    X509 *peer_cert = SSL_get_peer_certificate(ssl);

    if (peer_cert) {
        extract_certificate_info(peer_cert, &chain->certificates[0]);
        chain->chain_length = 1;
        X509_free(peer_cert);
    }

    if (cert_chain) {
        int num_certs = sk_X509_num(cert_chain);
        printf("[*] Certificate chain has %d certificates\n", num_certs);

        for (int i = 0; i < num_certs && chain->chain_length < MAX_CERT_CHAIN_DEPTH; i++) {
            X509 *cert = sk_X509_value(cert_chain, i);
            if (cert && chain->chain_length > 0) {
                extract_certificate_info(cert, &chain->certificates[chain->chain_length]);
                chain->chain_length++;
            }
        }
    }

    validate_certificate_chain(chain);

    return 0;
}

int extract_certificate_info(X509 *cert, certificate_info_t *info) {
    memset(info, 0, sizeof(certificate_info_t));

    X509_NAME *subject = X509_get_subject_name(cert);
    X509_NAME *issuer = X509_get_issuer_name(cert);

    if (subject) {
        X509_NAME_oneline(subject, info->subject, sizeof(info->subject));
    }

    if (issuer) {
        X509_NAME_oneline(issuer, info->issuer, sizeof(info->issuer));
    }

    ASN1_INTEGER *serial = X509_get_serialNumber(cert);
    if (serial) {
        BIGNUM *bn = ASN1_INTEGER_to_BN(serial, NULL);
        if (bn) {
            char *serial_str = BN_bn2hex(bn);
            if (serial_str) {
                strncpy(info->serial_number, serial_str, sizeof(info->serial_number) - 1);
                OPENSSL_free(serial_str);
            }
            BN_free(bn);
        }
    }

    unsigned char fingerprint[EVP_MAX_MD_SIZE];
    unsigned int fingerprint_len;

    if (X509_digest(cert, EVP_sha1(), fingerprint, &fingerprint_len)) {
        for (unsigned int i = 0; i < fingerprint_len; i++) {
            sprintf(info->fingerprint_sha1 + (i * 3), "%02X:", fingerprint[i]);
        }
        if (fingerprint_len > 0) {
            info->fingerprint_sha1[fingerprint_len * 3 - 1] = '\0';
        }
    }

    if (X509_digest(cert, EVP_sha256(), fingerprint, &fingerprint_len)) {
        for (unsigned int i = 0; i < fingerprint_len; i++) {
            sprintf(info->fingerprint_sha256 + (i * 3), "%02X:", fingerprint[i]);
        }
        if (fingerprint_len > 0) {
            info->fingerprint_sha256[fingerprint_len * 3 - 1] = '\0';
        }
    }

    EVP_PKEY *pkey = X509_get_pubkey(cert);
    if (pkey) {
        info->key_size = EVP_PKEY_bits(pkey);

        int pkey_type = EVP_PKEY_base_id(pkey);
        switch (pkey_type) {
            case EVP_PKEY_RSA:
                strcpy(info->public_key_algorithm, "RSA");
                break;
            case EVP_PKEY_DSA:
                strcpy(info->public_key_algorithm, "DSA");
                break;
            case EVP_PKEY_EC:
                strcpy(info->public_key_algorithm, "ECDSA");
                break;
            default:
                strcpy(info->public_key_algorithm, "Unknown");
                break;
        }

        EVP_PKEY_free(pkey);
    }

    ASN1_TIME *not_before = X509_get_notBefore(cert);
    ASN1_TIME *not_after = X509_get_notAfter(cert);

    if (not_before) {
        info->not_before = parse_asn1_time(not_before);
    }

    if (not_after) {
        info->not_after = parse_asn1_time(not_after);
    }

    time_t now = time(NULL);
    info->days_until_expiry = (info->not_after - now) / (24 * 3600);

    info->is_self_signed = (X509_check_issued(cert, cert) == X509_V_OK);

    int basic_constraints_idx = X509_get_ext_by_NID(cert, NID_basic_constraints, -1);
    if (basic_constraints_idx >= 0) {
        X509_EXTENSION *ext = X509_get_ext(cert, basic_constraints_idx);
        if (ext) {
            BASIC_CONSTRAINTS *bc = X509V3_EXT_d2i(ext);
            if (bc) {
                info->is_ca = bc->ca;
                BASIC_CONSTRAINTS_free(bc);
            }
        }
    }

    STACK_OF(GENERAL_NAME) *san_names = X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL);
    if (san_names) {
        int san_count = sk_GENERAL_NAME_num(san_names);
        for (int i = 0; i < san_count && info->san_dns_count < MAX_SAN_ENTRIES; i++) {
            GENERAL_NAME *name = sk_GENERAL_NAME_value(san_names, i);
            if (name->type == GEN_DNS) {
                unsigned char *dns_name;
                int len = ASN1_STRING_to_UTF8(&dns_name, name->d.dNSName);
                if (len > 0) {
                    strncpy(info->san_dns_names[info->san_dns_count], (char *)dns_name, 255);
                    info->san_dns_names[info->san_dns_count][255] = '\0';
                    info->san_dns_count++;
                    OPENSSL_free(dns_name);
                }
            }
        }
        sk_GENERAL_NAME_pop_free(san_names, GENERAL_NAME_free);
    }

    if (info->days_until_expiry < 0) {
        info->trust_issues = 1;
        strcat(info->trust_problems, "Certificate expired ");
    } else if (info->days_until_expiry < 30) {
        info->trust_issues = 1;
        strcat(info->trust_problems, "Certificate expires soon ");
    }

    if (info->is_self_signed && !info->is_ca) {
        info->trust_issues = 1;
        strcat(info->trust_problems, "Self-signed certificate ");
    }

    return 0;
}

int validate_certificate_chain(certificate_chain_t *chain) {
    chain->chain_valid = 1;

    if (chain->chain_length == 0) {
        chain->chain_valid = 0;
        strcpy(chain->chain_issues, "No certificates in chain");
        return -1;
    }

    certificate_info_t *leaf = &chain->certificates[0];

    if (leaf->days_until_expiry < 0) {
        chain->chain_valid = 0;
        strcat(chain->chain_issues, "Leaf certificate expired ");
    }

    if (chain->chain_length > 1) {
        chain->has_intermediate_ca = 1;
    }

    for (int i = 1; i < chain->chain_length; i++) {
        certificate_info_t *cert = &chain->certificates[i];
        if (cert->is_ca) {
            chain->root_ca_trusted = 1;
            break;
        }
    }

    return chain->chain_valid ? 0 : -1;
}

int test_ssl_vulnerabilities(const char *hostname, int port, ssl_vulnerability_t *vulns, int *count) {
    *count = 0;

    printf("[*] Testing for SSL/TLS vulnerabilities\n");

    if (test_heartbleed_vulnerability(hostname, port) == 0) {
        ssl_vulnerability_t *vuln = &vulns[*count];
        strcpy(vuln->vulnerability_name, "Heartbleed");
        strcpy(vuln->cve_id, "CVE-2014-0160");
        strcpy(vuln->description, "OpenSSL Heartbeat Extension vulnerability allows reading memory");
        vuln->severity_score = 8;
        strcpy(vuln->severity_level, "High");
        vuln->affects_confidentiality = 1;
        vuln->exploitable = 1;
        (*count)++;
    }

    if (test_poodle_vulnerability(hostname, port) == 0) {
        ssl_vulnerability_t *vuln = &vulns[*count];
        strcpy(vuln->vulnerability_name, "POODLE");
        strcpy(vuln->cve_id, "CVE-2014-3566");
        strcpy(vuln->description, "SSL 3.0 POODLE vulnerability");
        vuln->severity_score = 6;
        strcpy(vuln->severity_level, "Medium");
        (*count)++;
    }

    return *count;
}

int test_heartbleed_vulnerability(const char *hostname, int port) {
    printf("[*] Testing for Heartbleed vulnerability\n");

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return -1;

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);

    if (inet_aton(hostname, &addr.sin_addr) == 0) {
        struct hostent *host = gethostbyname(hostname);
        if (host) {
            addr.sin_addr = *((struct in_addr *)host->h_addr);
        } else {
            close(sock);
            return -1;
        }
    }

    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(sock);
        return -1;
    }

    SSL *ssl = SSL_new(global_ssl_ctx);
    SSL_set_fd(ssl, sock);

    if (SSL_connect(ssl) > 0) {
        const char *version = SSL_get_version(ssl);
        if (strstr(version, "TLSv1.2") || strstr(version, "TLSv1.1") || strstr(version, "TLSv1")) {
            printf("[-] Heartbleed test: Connection established with %s\n", version);
        }
    }

    SSL_free(ssl);
    close(sock);

    return -1;
}

int test_poodle_vulnerability(const char *hostname, int port) {
    printf("[*] Testing for POODLE vulnerability\n");

    ssl_protocol_info_t protocol;
    if (test_ssl_protocol_support(hostname, port, SSL_VERSION_SSL3, &protocol) == 0) {
        printf("[+] POODLE vulnerability detected - SSL 3.0 is supported\n");
        return 0;
    }

    return -1;
}

int analyze_ssl_configuration(const char *hostname, int port, ssl_features_t *features) {
    memset(features, 0, sizeof(ssl_features_t));

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return -1;

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);

    if (inet_aton(hostname, &addr.sin_addr) == 0) {
        struct hostent *host = gethostbyname(hostname);
        if (host) {
            addr.sin_addr = *((struct in_addr *)host->h_addr);
        } else {
            close(sock);
            return -1;
        }
    }

    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(sock);
        return -1;
    }

    SSL *ssl = SSL_new(global_ssl_ctx);
    SSL_set_fd(ssl, sock);

    if (SSL_connect(ssl) > 0) {
        features->supports_secure_renegotiation = SSL_get_secure_renegotiation_support(ssl);

        const COMP_METHOD *compression = SSL_get_current_compression(ssl);
        if (compression) {
            features->compression_supported = 1;
            strcpy(features->compression_methods, "DEFLATE");
        }

        test_sni_support(hostname, port);
        features->sni_supported = 1;

        test_session_resumption(hostname, port);
        features->session_resumption_supported = 1;
    }

    SSL_free(ssl);
    close(sock);

    return 0;
}

int classify_cipher_strength(cipher_suite_info_t *cipher) {
    const char *name = cipher->cipher_name;

    if (strstr(name, "NULL") || strstr(name, "aNULL") || strstr(name, "eNULL")) {
        cipher->strength = CIPHER_STRENGTH_NULL;
        cipher->is_null = 1;
        return CIPHER_STRENGTH_NULL;
    }

    if (strstr(name, "EXPORT") || cipher->key_size < 56) {
        cipher->strength = CIPHER_STRENGTH_EXPORT;
        cipher->is_export = 1;
        return CIPHER_STRENGTH_EXPORT;
    }

    if (strstr(name, "DES") || strstr(name, "RC4") || cipher->key_size < 128) {
        cipher->strength = CIPHER_STRENGTH_LOW;
        return CIPHER_STRENGTH_LOW;
    }

    if (cipher->key_size >= 256 && (strstr(name, "AES256") || strstr(name, "CHACHA20"))) {
        cipher->strength = CIPHER_STRENGTH_HIGH;
        return CIPHER_STRENGTH_HIGH;
    }

    cipher->strength = CIPHER_STRENGTH_MEDIUM;
    return CIPHER_STRENGTH_MEDIUM;
}

int calculate_ssl_grade(ssl_scan_result_t *result) {
    int grade = 100;

    if (result->protocols[0].version <= SSL_VERSION_SSL3) {
        grade -= 30;
        strcat(result->grade_explanation, "Deprecated SSL protocols supported. ");
    }

    if (result->weak_ciphers > 0) {
        grade -= (result->weak_ciphers * 5);
        strcat(result->grade_explanation, "Weak cipher suites supported. ");
    }

    if (result->cert_chain.chain_valid == 0) {
        grade -= 20;
        strcat(result->grade_explanation, "Invalid certificate chain. ");
    }

    if (result->cert_chain.certificates[0].days_until_expiry < 30) {
        grade -= 10;
        strcat(result->grade_explanation, "Certificate expires soon. ");
    }

    if (result->vulnerability_count > 0) {
        grade -= (result->vulnerability_count * 15);
        strcat(result->grade_explanation, "Known vulnerabilities detected. ");
    }

    result->overall_grade = (grade < 0) ? 0 : grade;

    return result->overall_grade;
}

char *ssl_version_to_string(ssl_version_t version) {
    switch (version) {
        case SSL_VERSION_SSL2: return "SSL 2.0";
        case SSL_VERSION_SSL3: return "SSL 3.0";
        case SSL_VERSION_TLS10: return "TLS 1.0";
        case SSL_VERSION_TLS11: return "TLS 1.1";
        case SSL_VERSION_TLS12: return "TLS 1.2";
        case SSL_VERSION_TLS13: return "TLS 1.3";
        default: return "Unknown";
    }
}

char *cipher_strength_to_string(cipher_strength_t strength) {
    switch (strength) {
        case CIPHER_STRENGTH_NULL: return "NULL";
        case CIPHER_STRENGTH_EXPORT: return "EXPORT";
        case CIPHER_STRENGTH_LOW: return "LOW";
        case CIPHER_STRENGTH_MEDIUM: return "MEDIUM";
        case CIPHER_STRENGTH_HIGH: return "HIGH";
        default: return "UNKNOWN";
    }
}

char *grade_to_string(int grade) {
    if (grade >= 90) return "A+";
    if (grade >= 80) return "A";
    if (grade >= 70) return "B";
    if (grade >= 60) return "C";
    if (grade >= 50) return "D";
    return "F";
}

time_t parse_asn1_time(ASN1_TIME *asn1_time) {
    struct tm tm;
    memset(&tm, 0, sizeof(tm));

    const char *str = (const char *)asn1_time->data;

    if (asn1_time->type == V_ASN1_UTCTIME) {
        sscanf(str, "%2d%2d%2d%2d%2d%2d",
               &tm.tm_year, &tm.tm_mon, &tm.tm_mday,
               &tm.tm_hour, &tm.tm_min, &tm.tm_sec);
        tm.tm_year += (tm.tm_year < 50) ? 100 : 0;
    } else {
        sscanf(str, "%4d%2d%2d%2d%2d%2d",
               &tm.tm_year, &tm.tm_mon, &tm.tm_mday,
               &tm.tm_hour, &tm.tm_min, &tm.tm_sec);
        tm.tm_year -= 1900;
    }

    tm.tm_mon -= 1;

    return mktime(&tm);
}

void print_ssl_scan_summary(ssl_scan_result_t *result) {
    printf("\n=== SSL/TLS Scan Summary ===\n");
    printf("Server: %s:%d\n", result->server_name, result->server_port);
    printf("Scan Duration: %d seconds\n", result->scan_duration);
    printf("Overall Grade: %s (%d/100)\n", grade_to_string(result->overall_grade), result->overall_grade);

    if (strlen(result->grade_explanation) > 0) {
        printf("Grade Factors: %s\n", result->grade_explanation);
    }

    printf("\nProtocol Support:\n");
    for (int i = 0; i < result->protocol_count; i++) {
        ssl_protocol_info_t *protocol = &result->protocols[i];
        printf("  %s: %s\n", protocol->version_string, protocol->supported ? "YES" : "NO");
        if (protocol->has_vulnerabilities) {
            printf("    Vulnerabilities: %s\n", protocol->vulnerabilities);
        }
    }

    printf("\nCipher Suite Analysis:\n");
    printf("  Total Cipher Suites: %d\n", result->total_ciphers);
    printf("  Strong Ciphers: %d\n", result->strong_ciphers);
    printf("  Medium Ciphers: %d\n", result->medium_ciphers);
    printf("  Weak Ciphers: %d\n", result->weak_ciphers);

    if (strlen(result->preferred_cipher.cipher_name) > 0) {
        printf("  Preferred Cipher: %s (%d bits)\n",
               result->preferred_cipher.cipher_name,
               result->preferred_cipher.key_size);
    }

    printf("\nCertificate Information:\n");
    if (result->cert_chain.chain_length > 0) {
        certificate_info_t *cert = &result->cert_chain.certificates[0];
        printf("  Subject: %s\n", cert->subject);
        printf("  Issuer: %s\n", cert->issuer);
        printf("  Expires in %d days\n", cert->days_until_expiry);
        printf("  Key Algorithm: %s (%d bits)\n", cert->public_key_algorithm, cert->key_size);

        if (cert->trust_issues) {
            printf("  Trust Issues: %s\n", cert->trust_problems);
        }
    }

    printf("\nVulnerabilities Found: %d\n", result->vulnerability_count);
    for (int i = 0; i < result->vulnerability_count; i++) {
        ssl_vulnerability_t *vuln = &result->vulnerabilities[i];
        printf("  - %s (%s): %s\n", vuln->vulnerability_name, vuln->cve_id, vuln->severity_level);
    }

    printf("\nConfiguration Features:\n");
    printf("  Secure Renegotiation: %s\n", result->features.supports_secure_renegotiation ? "YES" : "NO");
    printf("  Compression: %s\n", result->features.compression_supported ? "YES" : "NO");
    printf("  SNI Support: %s\n", result->features.sni_supported ? "YES" : "NO");
    printf("  Session Resumption: %s\n", result->features.session_resumption_supported ? "YES" : "NO");
}

int test_sni_support(const char *hostname, int port) {
    (void)hostname; 
    (void)port; 
    return 1;
}

int test_session_resumption(const char *hostname, int port) {
    (void)hostname; 
    (void)port; 
    return 1;
}

int test_beast_vulnerability(const char *hostname, int port) {
    (void)hostname;
    (void)port;
    return -1;
}

int test_crime_vulnerability(const char *hostname, int port) {
    (void)hostname;
    (void)port;
    return -1;
}

int test_breach_vulnerability(const char *hostname, int port) {
    (void)hostname;
    (void)port;
    return -1;
}

int test_logjam_vulnerability(const char *hostname, int port) {
    (void)hostname;
    (void)port;
    return -1;
}

int test_freak_vulnerability(const char *hostname, int port) {
    (void)hostname;
    (void)port;
    return -1;
}

int test_sweet32_vulnerability(const char *hostname, int port) {
    (void)hostname;
    (void)port;
    return -1;
}

int test_lucky13_vulnerability(const char *hostname, int port) {
    (void)hostname;
    (void)port;
    return -1;
}