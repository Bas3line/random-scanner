#ifndef FINGERPRINT_H
#define FINGERPRINT_H

#include "../core/scanner.h"

typedef struct {
    char name[64];
    char pattern[512];
    char version_regex[256];
    int confidence;
    char cpe[128];
} service_fingerprint_t;

typedef struct {
    char os_name[64];
    char version[64];
    char kernel[64];
    char arch[32];
    int confidence;
    char tcp_window[16];
    char tcp_options[128];
    int ttl;
} os_fingerprint_t;

typedef struct {
    char device_type[64];
    char vendor[64];
    char model[64];
    char firmware[64];
    int confidence;
} device_fingerprint_t;

typedef struct {
    char probe_name[64];
    char probe_data[2048];
    int probe_port;
    char expected_response[1024];
    char response_pattern[256];
} service_probe_t;

typedef struct {
    unsigned char tcp_window_size[2];
    unsigned char tcp_options[40];
    unsigned char ip_ttl;
    unsigned char ip_df_flag;
    unsigned char tcp_quirks;
    char signature[128];
} tcp_fingerprint_t;

extern service_fingerprint_t service_fingerprints[5000];
extern os_fingerprint_t os_fingerprints[1000];
extern device_fingerprint_t device_fingerprints[2000];
extern service_probe_t service_probes[500];
extern tcp_fingerprint_t tcp_fingerprints[10000];

int load_service_fingerprints(const char *filename);
int load_os_fingerprints(const char *filename);
int load_device_fingerprints(const char *filename);
int load_service_probes(const char *filename);
int load_tcp_fingerprints(const char *filename);

int fingerprint_service(const char *target, int port, char *service_name, char *version);
int fingerprint_os(const char *target, char *os_name, char *version, int *confidence);
int fingerprint_device(const char *target, char *device_type, char *vendor, char *model);
int advanced_service_detection(const char *target, int port, char *service_info);
int tcp_os_fingerprint(const char *target, os_fingerprint_t *result);

int probe_ssh(const char *target, int port, char *version);
int probe_http(const char *target, int port, char *server_info);
int probe_ftp(const char *target, int port, char *version);
int probe_smtp(const char *target, int port, char *version);
int probe_dns(const char *target, int port, char *version);
int probe_snmp(const char *target, int port, char *version);
int probe_mysql(const char *target, int port, char *version);
int probe_postgresql(const char *target, int port, char *version);
int probe_redis(const char *target, int port, char *version);
int probe_mongodb(const char *target, int port, char *version);
int probe_elasticsearch(const char *target, int port, char *version);
int probe_docker(const char *target, int port, char *version);
int probe_kubernetes(const char *target, int port, char *version);

#endif