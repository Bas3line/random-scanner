#ifndef SSL_ANALYZER_H
#define SSL_ANALYZER_H

#include "../core/scanner.h"
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/err.h>
#include <openssl/bio.h>
#include <openssl/pem.h>

typedef struct {
    char version[32];
    char cipher_suite[128];
    char key_exchange[64];
    char authentication[64];
    char encryption[64];
    char mac[32];
    int key_size;
    int perfect_forward_secrecy;
} ssl_cipher_info_t;

typedef struct {
    char subject[512];
    char issuer[512];
    char serial_number[64];
    char not_before[32];
    char not_after[32];
    char fingerprint_sha1[64];
    char fingerprint_sha256[128];
    char signature_algorithm[64];
    char public_key_algorithm[64];
    int public_key_size;
    char **san_entries;
    int san_count;
    int is_self_signed;
    int is_expired;
    int days_until_expiry;
} ssl_certificate_t;

typedef struct {
    char target[256];
    int port;
    int ssl_supported;
    char supported_protocols[256];
    ssl_cipher_info_t *cipher_suites;
    int cipher_count;
    ssl_certificate_t certificate;
    int vulnerable_to_heartbleed;
    int vulnerable_to_poodle;
    int vulnerable_to_beast;
    int vulnerable_to_crime;
    int vulnerable_to_breach;
    int vulnerable_to_freak;
    int vulnerable_to_logjam;
    int vulnerable_to_drown;
    int supports_compression;
    int supports_renegotiation;
    int certificate_transparency;
    int hsts_enabled;
    int hpkp_enabled;
    char security_grade[8];
} ssl_scan_result_t;

typedef struct {
    char protocol_name[32];
    int protocol_version;
    char version_string[64];
} ssl_protocol_t;

extern ssl_protocol_t supported_protocols[];
extern int protocol_count;

int init_ssl_scanner(void);
void cleanup_ssl_scanner(void);
int scan_ssl_service(const char *target, int port, ssl_scan_result_t *result);
int enumerate_ssl_protocols(const char *target, int port, char *protocols);
int enumerate_ssl_ciphers(const char *target, int port, ssl_cipher_info_t **ciphers, int *count);
int analyze_ssl_certificate(SSL *ssl, ssl_certificate_t *cert);
int check_ssl_vulnerabilities(const char *target, int port, ssl_scan_result_t *result);
int test_heartbleed(const char *target, int port);
int test_poodle(const char *target, int port);
int test_beast(const char *target, int port);
int test_crime(const char *target, int port);
int test_freak(const char *target, int port);
int test_logjam(const char *target, int port);
int test_drown(const char *target, int port);
int check_certificate_transparency(const char *target, int port);
int check_hsts(const char *target, int port);
int check_hpkp(const char *target, int port);
int grade_ssl_security(ssl_scan_result_t *result);

#endif