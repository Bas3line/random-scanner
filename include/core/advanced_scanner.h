#ifndef ADVANCED_SCANNER_H
#define ADVANCED_SCANNER_H

#include "scanner.h"
#include "../network/network.h"

typedef struct {
    char technique_name[128];
    int evasion_level;
    char description[256];
    int (*apply_technique)(const char *target, int port, char *modified_packet);
} evasion_technique_t;

typedef struct {
    char os_name[64];
    char version[64];
    int ttl_value;
    int window_size;
    char tcp_options[128];
    int confidence;
} os_fingerprint_result_t;

typedef struct {
    char device_type[64];
    char vendor[128];
    char model[64];
    char firmware_version[64];
    int confidence_score;
} device_fingerprint_result_t;

int perform_os_fingerprinting(const char *target, os_fingerprint_result_t *result);
int tcp_connect_fingerprinting(const char *target, os_fingerprint_result_t *result);
void analyze_tcp_response(ip_header_t *ip_header, tcp_header_t *tcp_header, os_fingerprint_result_t *result);
void analyze_http_response(const char *response, os_fingerprint_result_t *result);

int perform_device_fingerprinting(const char *target, device_fingerprint_result_t *result);
int get_mac_address(const char *target, char *mac_address);
void lookup_vendor_by_oui(const char *oui, char *vendor);

int apply_evasion_techniques(const char *target, int port, int technique_mask);
int perform_advanced_port_scan(const char *target, int *ports, int port_count, int scan_options);
int scan_network_range(const char *network_range, int port, scan_report_t *results);

int perform_service_enumeration(const char *target, int port, const char *service, char *enum_results);
int enumerate_http_service(const char *target, int port, char *results);
int enumerate_ftp_service(const char *target, int port, char *results);
int enumerate_ssh_service(const char *target, int port, char *results);
int enumerate_smtp_service(const char *target, int port, char *results);
int enumerate_snmp_service(const char *target, int port, char *results);

#endif