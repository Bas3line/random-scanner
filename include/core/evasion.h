#ifndef EVASION_H
#define EVASION_H

#include "../core/scanner.h"
#include "../network/network.h"
#include <time.h>
#include <sys/time.h>

#define MAX_DECOYS 64
#define MAX_FRAGMENTS 256
#define MAX_PAYLOADS 32
#define MAX_USER_AGENTS 16
#define MAX_PROXIES 8

typedef enum {
    TIMING_PARANOID = 0,
    TIMING_SNEAKY = 1,
    TIMING_POLITE = 2,
    TIMING_NORMAL = 3,
    TIMING_AGGRESSIVE = 4,
    TIMING_INSANE = 5
} timing_template_t;

typedef enum {
    SCAN_METHOD_TCP_CONNECT = 1,
    SCAN_METHOD_TCP_SYN = 2,
    SCAN_METHOD_TCP_ACK = 3,
    SCAN_METHOD_TCP_FIN = 4,
    SCAN_METHOD_TCP_NULL = 5,
    SCAN_METHOD_TCP_XMAS = 6,
    SCAN_METHOD_UDP = 7,
    SCAN_METHOD_ICMP = 8,
    SCAN_METHOD_SCTP_INIT = 9,
    SCAN_METHOD_IP_PROTOCOL = 10
} scan_method_t;

typedef enum {
    FRAGMENTATION_NONE = 0,
    FRAGMENTATION_8_BYTES = 1,
    FRAGMENTATION_16_BYTES = 2,
    FRAGMENTATION_24_BYTES = 3,
    FRAGMENTATION_RANDOM = 4,
    FRAGMENTATION_OVERLAP = 5
} fragmentation_type_t;

typedef struct {
    char decoy_ips[MAX_DECOYS][16];
    int decoy_count;
    int randomize_order;
    int real_ip_position;
} decoy_config_t;

typedef struct {
    timing_template_t timing_template;
    int min_rtt_timeout;
    int max_rtt_timeout;
    int initial_rtt_timeout;
    int max_retries;
    int host_timeout;
    int scan_delay;
    int max_scan_delay;
    double parallelism;
    int min_parallelism;
    int max_parallelism;
    int min_hostgroup;
    int max_hostgroup;
    int min_rate;
    int max_rate;
} timing_config_t;

typedef struct {
    fragmentation_type_t frag_type;
    int fragment_size;
    int overlap_size;
    int random_fragment_order;
    char custom_payloads[MAX_PAYLOADS][512];
    int payload_count;
} fragmentation_config_t;

typedef struct {
    char source_ip[16];
    int source_port;
    int randomize_source_port;
    int spoof_source_ip;
    char interface[32];
    int ttl_value;
    int ip_options_length;
    char ip_options[40];
    int data_length;
    char custom_data[1024];
} packet_craft_config_t;

typedef struct {
    char proxy_chain[MAX_PROXIES][64];
    int proxy_count;
    char proxy_type[16];
    char proxy_auth[128];
    int proxy_timeout;
    int use_tor;
    char tor_control_port[8];
} proxy_config_t;

typedef struct {
    char user_agents[MAX_USER_AGENTS][256];
    int user_agent_count;
    char http_headers[2048];
    char ssl_ciphers[512];
    int use_random_user_agent;
    int http_tunneling;
    char http_proxy[64];
} http_evasion_config_t;

typedef struct {
    decoy_config_t decoy_config;
    timing_config_t timing_config;
    fragmentation_config_t frag_config;
    packet_craft_config_t packet_config;
    proxy_config_t proxy_config;
    http_evasion_config_t http_config;

    int idle_scan_zombie_host;
    int bounce_scan_ftp_relay;
    int source_port_manipulation;
    int window_size_manipulation;
    int urgent_pointer_manipulation;

    scan_method_t scan_methods[10];
    int scan_method_count;
    int randomize_scan_methods;

    int anti_firewall_techniques;
    int anti_ids_techniques;
    int anti_ips_techniques;
    int steganographic_techniques;

    char log_file[256];
    int verbose_logging;
    time_t scan_start_time;
} evasion_config_t;

typedef struct {
    int packets_sent;
    int packets_received;
    int scan_duration;
    int detection_attempts;
    int successful_evasions;
    int failed_evasions;
    char detected_security_systems[1024];
    char evasion_techniques_used[2048];
} evasion_stats_t;

int init_evasion_system(evasion_config_t *config);
int configure_timing_evasion(evasion_config_t *config, timing_template_t template);
int setup_decoy_scanning(evasion_config_t *config, const char *decoy_list);
int configure_fragmentation(evasion_config_t *config, fragmentation_type_t type, int size);
int setup_source_spoofing(evasion_config_t *config, const char *source_ip, int source_port);
int configure_proxy_chain(evasion_config_t *config, const char *proxy_list);
int setup_http_evasion(evasion_config_t *config);

int perform_decoy_scan(const char *target, int port, evasion_config_t *config);
int perform_fragmented_scan(const char *target, int port, evasion_config_t *config);
int perform_idle_scan(const char *target, int port, const char *zombie_host, evasion_config_t *config);
int perform_bounce_scan(const char *target, int port, const char *ftp_relay, evasion_config_t *config);
int perform_slow_scan(const char *target, int port, evasion_config_t *config);

int randomize_packet_timing(evasion_config_t *config);
int randomize_packet_size(evasion_config_t *config);
int randomize_scan_order(int *ports, int port_count);
int randomize_tcp_sequence_numbers(void);
int randomize_ip_identification(void);

int detect_firewall_presence(const char *target, evasion_config_t *config);
int detect_ids_presence(const char *target, evasion_config_t *config);
int detect_rate_limiting(const char *target, evasion_config_t *config);
int bypass_firewall_rules(const char *target, int port, evasion_config_t *config);
int evade_intrusion_detection(const char *target, evasion_config_t *config);

int craft_steganographic_packets(const char *target, int port, const char *hidden_data);
int use_covert_channels(const char *target, int port, evasion_config_t *config);
int implement_traffic_morphing(evasion_config_t *config);
int perform_protocol_tunneling(const char *target, int port, const char *protocol);

int tcp_fin_scan(const char *target, int port, int timeout);
int tcp_null_scan(const char *target, int port, int timeout);
int tcp_xmas_scan(const char *target, int port, int timeout);
int tcp_ack_scan(const char *target, int port, int timeout);
int tcp_window_scan(const char *target, int port, int timeout);
int tcp_maimon_scan(const char *target, int port, int timeout);
int sctp_init_scan(const char *target, int port, int timeout);
int ip_protocol_scan(const char *target, int protocol, int timeout);

int apply_timing_template(evasion_config_t *config, timing_template_t template);
void calculate_adaptive_timing(evasion_config_t *config, double rtt, int retries);
int implement_exponential_backoff(evasion_config_t *config);
int use_jitter_timing(evasion_config_t *config);

int generate_fake_rst_packets(const char *target, int port);
int send_keepalive_packets(const char *target, int port);
int implement_tcp_simultaneous_open(const char *target, int port);
int use_overlapping_fragments(const char *target, int port, const char *data);

void log_evasion_attempt(evasion_config_t *config, const char *technique, int success);
void update_evasion_stats(evasion_config_t *config, evasion_stats_t *stats);
void print_evasion_report(evasion_stats_t *stats);
void save_evasion_profile(evasion_config_t *config, const char *filename);
int load_evasion_profile(evasion_config_t *config, const char *filename);

#endif