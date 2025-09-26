#ifndef NETWORK_H
#define NETWORK_H

#include "../core/scanner.h"

typedef struct {
    struct sockaddr_in addr;
    int sockfd;
    int raw_sockfd;
    char interface[32];
} network_context_t;

typedef struct {
    unsigned char version_ihl;
    unsigned char tos;
    unsigned short tot_len;
    unsigned short id;
    unsigned short frag_off;
    unsigned char ttl;
    unsigned char protocol;
    unsigned short check;
    unsigned int saddr;
    unsigned int daddr;
} ip_header_t;

typedef struct {
    unsigned short source;
    unsigned short dest;
    unsigned int seq;
    unsigned int ack_seq;
    unsigned char res1:4;
    unsigned char doff:4;
    unsigned char fin:1;
    unsigned char syn:1;
    unsigned char rst:1;
    unsigned char psh:1;
    unsigned char ack:1;
    unsigned char urg:1;
    unsigned char res2:2;
    unsigned short window;
    unsigned short check;
    unsigned short urg_ptr;
} tcp_header_t;

typedef struct {
    unsigned short source;
    unsigned short dest;
    unsigned short len;
    unsigned short check;
} udp_header_t;

int init_raw_socket(void);
int craft_syn_packet(char *packet, const char *src_ip, const char *dst_ip, int src_port, int dst_port);
int send_raw_packet(int sockfd, const char *packet, int len, const char *dst_ip);
int tcp_connect_scan(const char *target, int port, int timeout);
int tcp_syn_scan(const char *target, int port, int timeout);
int udp_scan(const char *target, int port, int timeout);
int stealth_scan(const char *target, int port, int timeout);
int banner_grab(const char *target, int port, char *banner, int banner_size);
int advanced_banner_grab(const char *target, int port, char *banner, int banner_size, const char *probe);
unsigned short checksum(void *b, int len);
char *get_local_ip(void);
int resolve_hostname(const char *hostname, char *ip);
int traceroute(const char *target, int max_hops);
int port_knock(const char *target, int *ports, int port_count);

#endif