#ifndef SCANNER_CORE_H
#define SCANNER_CORE_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/time.h>
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <sys/select.h>
#include <netdb.h>

#define MAX_THREADS 1000
#define MAX_PORTS 65536
#define MAX_TARGETS 1024
#define MAX_BANNER_SIZE 4096
#define MAX_HTTP_RESPONSE 8192
#define MAX_CVE_DB_SIZE 50000
#define MAX_SIGNATURE_SIZE 2048
#define MAX_PAYLOAD_SIZE 4096
#define MAX_REPORT_SIZE 1048576

#define SCAN_TYPE_TCP 1
#define SCAN_TYPE_UDP 2
#define SCAN_TYPE_SYN 3
#define SCAN_TYPE_CONNECT 4
#define SCAN_TYPE_STEALTH 5

#define SEVERITY_LOW 1
#define SEVERITY_MEDIUM 2
#define SEVERITY_HIGH 3
#define SEVERITY_CRITICAL 4

typedef struct {
    char target[256];
    int port_start;
    int port_end;
    int scan_type;
    int timeout;
    int threads;
    int verbose;
    int stealth;
    int aggressive;
    char output_file[512];
    int enable_ssl_scan;
    int enable_web_scan;
    int enable_cloud_scan;
    int enable_vuln_scan;
} scan_config_t;

typedef struct {
    int port;
    int state;
    char service[128];
    char version[256];
    char banner[MAX_BANNER_SIZE];
    double response_time;
    int ssl_enabled;
    char ssl_version[64];
    char ssl_cipher[128];
} port_result_t;

typedef struct {
    char cve_id[32];
    char title[512];
    char description[2048];
    int severity;
    double score;
    char service[128];
    char version_pattern[256];
    char exploit_url[512];
} vulnerability_t;

typedef struct {
    char signature[MAX_SIGNATURE_SIZE];
    char service_name[128];
    char version_regex[256];
    int port;
    int protocol;
} service_signature_t;

typedef struct {
    char payload[MAX_PAYLOAD_SIZE];
    char description[512];
    char target_service[128];
    int payload_type;
} exploit_payload_t;

typedef struct {
    char target_ip[64];
    int total_ports_scanned;
    int open_ports;
    int closed_ports;
    int filtered_ports;
    port_result_t *port_results;
    vulnerability_t *vulnerabilities;
    int vuln_count;
    double scan_time;
    char scan_date[64];
    char cloud_provider[128];
    char cloud_services[1024];
} scan_report_t;

typedef struct {
    int thread_id;
    char target_ip[64];
    int *port_list;
    int port_count;
    int timeout;
    int scan_type;
    scan_report_t *report;
    pthread_mutex_t *report_mutex;
} thread_data_t;

typedef struct {
    char provider[64];
    char service_name[128];
    char endpoint_pattern[256];
    int default_port;
    char detection_method[128];
} cloud_service_t;

extern vulnerability_t vuln_database[MAX_CVE_DB_SIZE];
extern service_signature_t service_signatures[10000];
extern exploit_payload_t exploit_payloads[5000];
extern cloud_service_t cloud_services[1000];
extern int vuln_db_size;
extern int sig_db_size;
extern int payload_db_size;
extern int cloud_db_size;

int init_scanner(void);
void cleanup_scanner(void);
int load_vulnerability_database(const char *filename);
int load_service_signatures(const char *filename);
int load_exploit_payloads(const char *filename);
int load_cloud_services(const char *filename);
void print_banner(void);
void show_usage(const char *program_name);

#endif