#ifndef SSL_ANALYZER_H
#define SSL_ANALYZER_H

#include "../core/scanner.h"
#include "../network/network.h"
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/bio.h>
#include <openssl/pem.h>

#define MAX_CIPHER_SUITES 256
#define MAX_PROTOCOLS 16
#define MAX_CERTIFICATES 32
#define MAX_CERT_CHAIN_DEPTH 10
#define MAX_SSL_VULNERABILITIES 128
#define MAX_EXTENSIONS 64
#define MAX_SAN_ENTRIES 32

typedef enum {
    SSL_VERSION_SSL2 = 0x0002,
    SSL_VERSION_SSL3 = 0x0300,
    SSL_VERSION_TLS10 = 0x0301,
    SSL_VERSION_TLS11 = 0x0302,
    SSL_VERSION_TLS12 = 0x0303,
    SSL_VERSION_TLS13 = 0x0304
} ssl_version_t;

typedef enum {
    CIPHER_STRENGTH_NULL = 0,
    CIPHER_STRENGTH_EXPORT = 1,
    CIPHER_STRENGTH_LOW = 2,
    CIPHER_STRENGTH_MEDIUM = 3,
    CIPHER_STRENGTH_HIGH = 4
} cipher_strength_t;

typedef enum {
    KEY_EXCHANGE_RSA = 1,
    KEY_EXCHANGE_DH = 2,
    KEY_EXCHANGE_ECDH = 3,
    KEY_EXCHANGE_ECDHE = 4,
    KEY_EXCHANGE_DHE = 5,
    KEY_EXCHANGE_PSK = 6,
    KEY_EXCHANGE_NULL = 7
} key_exchange_t;

typedef enum {
    AUTHENTICATION_RSA = 1,
    AUTHENTICATION_DSS = 2,
    AUTHENTICATION_ECDSA = 3,
    AUTHENTICATION_PSK = 4,
    AUTHENTICATION_NULL = 5
} authentication_t;

typedef enum {
    ENCRYPTION_NULL = 0,
    ENCRYPTION_DES = 1,
    ENCRYPTION_3DES = 2,
    ENCRYPTION_AES128 = 3,
    ENCRYPTION_AES256 = 4,
    ENCRYPTION_RC4 = 5,
    ENCRYPTION_CHACHA20 = 6
} encryption_algorithm_t;

typedef enum {
    MAC_NULL = 0,
    MAC_MD5 = 1,
    MAC_SHA1 = 2,
    MAC_SHA256 = 3,
    MAC_SHA384 = 4,
    MAC_AEAD = 5
} mac_algorithm_t;

typedef struct {
    char cipher_name[128];
    unsigned int cipher_id;
    ssl_version_t min_version;
    ssl_version_t max_version;
    cipher_strength_t strength;
    key_exchange_t key_exchange;
    authentication_t authentication;
    encryption_algorithm_t encryption;
    mac_algorithm_t mac;
    int key_size;
    int is_forward_secret;
    int is_anonymous;
    int is_export;
    int is_null;
    int preference_order;
} cipher_suite_info_t;

typedef struct {
    ssl_version_t version;
    int supported;
    int preferred;
    char version_string[16];
    cipher_suite_info_t supported_ciphers[MAX_CIPHER_SUITES];
    int cipher_count;
    int has_vulnerabilities;
    char vulnerabilities[1024];
} ssl_protocol_info_t;

typedef struct {
    char subject[512];
    char issuer[512];
    char serial_number[64];
    char fingerprint_sha1[64];
    char fingerprint_sha256[96];
    char signature_algorithm[64];
    char public_key_algorithm[64];
    int key_size;
    time_t not_before;
    time_t not_after;
    int days_until_expiry;
    int is_self_signed;
    int is_ca;
    int is_wildcard;
    char san_dns_names[MAX_SAN_ENTRIES][256];
    int san_dns_count;
    char san_ip_addresses[MAX_SAN_ENTRIES][64];
    int san_ip_count;
    char extensions[MAX_EXTENSIONS][256];
    int extension_count;
    int trust_issues;
    char trust_problems[512];
    int revocation_status;
    char ocsp_url[256];
    char crl_url[256];
} certificate_info_t;

typedef struct {
    int chain_length;
    certificate_info_t certificates[MAX_CERT_CHAIN_DEPTH];
    int chain_valid;
    int has_intermediate_ca;
    int root_ca_trusted;
    char chain_issues[1024];
    int certificate_transparency_logs;
} certificate_chain_t;

typedef struct {
    char vulnerability_name[128];
    char cve_id[32];
    char description[512];
    int severity_score;
    char severity_level[16];
    int affects_confidentiality;
    int affects_integrity;
    int affects_availability;
    char affected_versions[256];
    char mitigation[512];
    int exploitable;
    char references[512];
} ssl_vulnerability_t;

typedef struct {
    int supports_secure_renegotiation;
    int client_initiated_renegotiation;
    int compression_supported;
    char compression_methods[128];
    int heartbeat_supported;
    int heartbleed_vulnerable;
    int session_resumption_supported;
    int session_ticket_supported;
    int scsv_supported;
    int ocsp_stapling_supported;
    int sni_supported;
    int alpn_supported;
    char alpn_protocols[256];
    int npn_supported;
    char npn_protocols[256];
} ssl_features_t;

typedef struct {
    char server_name[256];
    int server_port;

    ssl_protocol_info_t protocols[MAX_PROTOCOLS];
    int protocol_count;
    ssl_version_t preferred_protocol;

    cipher_suite_info_t preferred_cipher;
    cipher_suite_info_t supported_ciphers[MAX_CIPHER_SUITES];
    int total_ciphers;
    int weak_ciphers;
    int medium_ciphers;
    int strong_ciphers;

    certificate_chain_t cert_chain;

    ssl_features_t features;

    ssl_vulnerability_t vulnerabilities[MAX_SSL_VULNERABILITIES];
    int vulnerability_count;

    int overall_grade;
    char grade_explanation[1024];

    double response_time;
    int connection_successful;
    char error_message[256];

    time_t scan_timestamp;
    int scan_duration;
} ssl_scan_result_t;

typedef struct {
    int test_ssl2;
    int test_ssl3;
    int test_tls10;
    int test_tls11;
    int test_tls12;
    int test_tls13;
    int test_weak_ciphers;
    int test_certificate_issues;
    int test_vulnerabilities;
    int test_configuration;
    int deep_cipher_analysis;
    int check_certificate_transparency;
    int verify_certificate_chain;
    int test_renegotiation;
    int test_compression;
    int test_heartbleed;
    int timeout_seconds;
    char sni_hostname[256];
} ssl_scan_options_t;

int init_ssl_analyzer(void);
void cleanup_ssl_analyzer(void);

int perform_comprehensive_ssl_scan(const char *hostname, int port, ssl_scan_result_t *result);
int perform_ssl_scan_with_options(const char *hostname, int port, ssl_scan_options_t *options, ssl_scan_result_t *result);

int test_ssl_protocol_support(const char *hostname, int port, ssl_version_t version, ssl_protocol_info_t *protocol);
int enumerate_supported_ciphers(const char *hostname, int port, ssl_version_t version, cipher_suite_info_t *ciphers, int *count);
int get_preferred_cipher(const char *hostname, int port, ssl_version_t version, cipher_suite_info_t *cipher);

int analyze_certificate_chain(SSL *ssl, certificate_chain_t *chain);
int extract_certificate_info(X509 *cert, certificate_info_t *info);
int validate_certificate_chain(certificate_chain_t *chain);
int check_certificate_expiry(certificate_info_t *cert);
int verify_certificate_hostname(certificate_info_t *cert, const char *hostname);

int test_ssl_vulnerabilities(const char *hostname, int port, ssl_vulnerability_t *vulns, int *count);
int test_heartbleed_vulnerability(const char *hostname, int port);
int test_poodle_vulnerability(const char *hostname, int port);
int test_beast_vulnerability(const char *hostname, int port);
int test_crime_vulnerability(const char *hostname, int port);
int test_breach_vulnerability(const char *hostname, int port);
int test_logjam_vulnerability(const char *hostname, int port);
int test_freak_vulnerability(const char *hostname, int port);
int test_sweet32_vulnerability(const char *hostname, int port);
int test_lucky13_vulnerability(const char *hostname, int port);

int analyze_ssl_configuration(const char *hostname, int port, ssl_features_t *features);
int test_secure_renegotiation(SSL *ssl);
int test_compression_support(SSL *ssl);
int test_session_resumption(const char *hostname, int port);
int test_ocsp_stapling(SSL *ssl);
int test_sni_support(const char *hostname, int port);
int test_alpn_support(SSL *ssl, char *protocols);

int classify_cipher_strength(cipher_suite_info_t *cipher);
int is_cipher_forward_secret(cipher_suite_info_t *cipher);
int is_cipher_deprecated(cipher_suite_info_t *cipher);
int analyze_key_exchange_strength(cipher_suite_info_t *cipher);

int calculate_ssl_grade(ssl_scan_result_t *result);
int generate_ssl_recommendations(ssl_scan_result_t *result, char *recommendations);

int check_certificate_transparency(certificate_info_t *cert);
int verify_ocsp_response(certificate_info_t *cert);
int check_certificate_revocation(certificate_info_t *cert);

void print_ssl_scan_summary(ssl_scan_result_t *result);
void print_detailed_ssl_report(ssl_scan_result_t *result);
void print_certificate_details(certificate_chain_t *chain);
void print_cipher_analysis(ssl_scan_result_t *result);
void print_ssl_vulnerability_summary(ssl_vulnerability_t *vulns, int count);

int export_ssl_report_json(ssl_scan_result_t *result, const char *filename);
int export_ssl_report_xml(ssl_scan_result_t *result, const char *filename);
int export_ssl_report_html(ssl_scan_result_t *result, const char *filename);

char *ssl_version_to_string(ssl_version_t version);
char *cipher_strength_to_string(cipher_strength_t strength);
char *grade_to_string(int grade);
time_t parse_asn1_time(ASN1_TIME *asn1_time);

#endif