#include "../../include/core/scanner.h"
#include "../../include/network/network.h"
#include "../../include/core/advanced_scanner.h"
#include <sys/utsname.h>
#include <ifaddrs.h>
#include <net/if.h>

typedef struct {
    int window_size;
    int ttl;
    int tcp_options;
    int sequence_predictability;
    char flags_response[32];
} tcp_stack_profile_t;

void craft_probe_packet(char *packet, const char *target, int port);
void parse_tcp_response(const char *response, tcp_stack_profile_t *profile);
double analyze_port_timing(const char *target);
void estimate_uptime(const char *target, char *uptime);
void analyze_network_path(const char *target, comprehensive_os_result_t *result);
void detect_timezone(const char *target, char *timezone);

typedef struct {
    char os_family[64];
    char os_version[128];
    char kernel_version[128];
    char architecture[32];
    int confidence_score;
    char detection_method[64];
    char tcp_stack_fingerprint[256];
    char uptime_estimate[64];
    char timezone[32];
    int open_ports_count;
    char service_fingerprints[1024];
} comprehensive_os_result_t;

typedef struct {
    int ttl_initial;
    int window_size;
    int tcp_options_order[10];
    int tcp_options_count;
    int mss_value;
    int window_scale;
    int timestamp_enabled;
    int sack_enabled;
    char quirks[128];
} tcp_stack_profile_t;

typedef struct {
    char os_name[64];
    tcp_stack_profile_t tcp_profile;
    char http_server_patterns[256];
    char ssh_banner_patterns[256];
    char service_versions[512];
    int confidence_weight;
} os_signature_database_t;

static os_signature_database_t os_signatures[] = {
    {
        "Linux 2.6.x-4.x",
        {64, 5840, {2, 4, 5, 1, 3}, 5, 1460, 7, 1, 1, "df_set,ecn_support"},
        "Apache|nginx|lighttpd",
        "OpenSSH_[4-8]\\.[0-9]",
        "OpenSSH,Apache,Samba",
        90
    },
    {
        "Windows 7/8/10",
        {128, 8192, {2, 3, 8, 1, 4}, 5, 1460, 8, 1, 1, "window_scale_factor_8"},
        "Microsoft-IIS|Microsoft-HTTPAPI",
        "SSH-.*Windows",
        "IIS,RDP,SMB",
        85
    },
    {
        "macOS 10.x/11.x",
        {64, 65535, {2, 3, 4, 1, 8}, 5, 1460, 6, 1, 1, "darwin_quirks"},
        "Apache|nginx",
        "OpenSSH_[7-8]\\.[0-9].*Darwin",
        "OpenSSH,Apache",
        80
    },
    {
        "FreeBSD",
        {64, 65535, {2, 4, 1, 3}, 4, 1460, 3, 1, 1, "freebsd_stack"},
        "Apache|nginx",
        "OpenSSH_[6-8]\\.[0-9].*FreeBSD",
        "OpenSSH,Apache",
        75
    },
    {
        "Cisco IOS",
        {255, 4128, {2, 4}, 2, 536, 0, 0, 0, "cisco_embedded"},
        "cisco-IOS|ConfD",
        "SSH-.*Cisco",
        "SSH,HTTP,SNMP",
        85
    }
};

static int os_sig_count = sizeof(os_signatures) / sizeof(os_signature_database_t);

int perform_comprehensive_os_detection(const char *target, comprehensive_os_result_t *result) {
    memset(result, 0, sizeof(comprehensive_os_result_t));

    printf("[*] Starting comprehensive OS detection for %s\n", target);

    tcp_stack_profile_t detected_profile;
    if (analyze_tcp_stack(target, &detected_profile) == 0) {
        printf("[*] TCP stack analysis completed\n");
    }

    char service_banners[2048] = {0};
    collect_service_banners(target, service_banners);

    char http_fingerprint[512] = {0};
    analyze_http_server(target, http_fingerprint);

    char ssh_banner[256] = {0};
    collect_ssh_banner(target, ssh_banner);

    int icmp_result = analyze_icmp_responses(target);

    double timing_signature = analyze_port_timing(target);

    int best_match = -1;
    int highest_score = 0;

    for (int i = 0; i < os_sig_count; i++) {
        int score = calculate_match_score(&detected_profile, &os_signatures[i],
                                        service_banners, http_fingerprint, ssh_banner);

        if (score > highest_score) {
            highest_score = score;
            best_match = i;
        }
    }

    if (best_match >= 0 && highest_score > 50) {
        strcpy(result->os_family, os_signatures[best_match].os_name);
        result->confidence_score = highest_score;
        strcpy(result->detection_method, "Multi-vector fingerprinting");

        estimate_uptime(target, result->uptime_estimate);
        detect_timezone(target, result->timezone);

        sprintf(result->tcp_stack_fingerprint,
                "TTL:%d,Win:%d,MSS:%d,WS:%d,TS:%d,SACK:%d",
                detected_profile.ttl_initial, detected_profile.window_size,
                detected_profile.mss_value, detected_profile.window_scale,
                detected_profile.timestamp_enabled, detected_profile.sack_enabled);
    } else {
        strcpy(result->os_family, "Unknown");
        result->confidence_score = 20;
        strcpy(result->detection_method, "Insufficient data");
    }

    analyze_network_path(target, result);

    return result->confidence_score > 50 ? 0 : -1;
}

int analyze_tcp_stack(const char *target, tcp_stack_profile_t *profile) {
    memset(profile, 0, sizeof(tcp_stack_profile_t));

    int raw_sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (raw_sock < 0) {
        return analyze_tcp_via_connect(target, profile);
    }

    struct sockaddr_in target_addr;
    target_addr.sin_family = AF_INET;
    target_addr.sin_addr.s_addr = inet_addr(target);

    char packet[4096];
    craft_probe_packet(packet, target, 80);

    sendto(raw_sock, packet, 60, 0, (struct sockaddr*)&target_addr, sizeof(target_addr));

    char response[4096];
    struct sockaddr_in from;
    socklen_t from_len = sizeof(from);

    struct timeval timeout = {5, 0};
    setsockopt(raw_sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    int bytes = recvfrom(raw_sock, response, sizeof(response), 0,
                        (struct sockaddr*)&from, &from_len);

    close(raw_sock);

    if (bytes > 0) {
        parse_tcp_response(response, profile);
        return 0;
    }

    return -1;
}

int analyze_tcp_via_connect(const char *target, tcp_stack_profile_t *profile) {

    struct timespec start, end;
    int test_ports[] = {22, 23, 25, 53, 80, 110, 143, 443, 993, 995};
    int port_count = sizeof(test_ports) / sizeof(test_ports[0]);

    double total_time = 0;
    int successful_connects = 0;

    for (int i = 0; i < port_count; i++) {
        clock_gettime(CLOCK_MONOTONIC, &start);

        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) continue;

        struct sockaddr_in addr;
        addr.sin_family = AF_INET;
        addr.sin_port = htons(test_ports[i]);
        addr.sin_addr.s_addr = inet_addr(target);

        int flags = fcntl(sock, F_GETFL, 0);
        fcntl(sock, F_SETFL, flags | O_NONBLOCK);

        connect(sock, (struct sockaddr*)&addr, sizeof(addr));

        fd_set write_fds;
        FD_ZERO(&write_fds);
        FD_SET(sock, &write_fds);

        struct timeval tv = {1, 0};
        int result = select(sock + 1, NULL, &write_fds, NULL, &tv);

        clock_gettime(CLOCK_MONOTONIC, &end);

        if (result > 0) {
            double connect_time = (end.tv_sec - start.tv_sec) * 1000.0 +
                                (end.tv_nsec - start.tv_nsec) / 1000000.0;
            total_time += connect_time;
            successful_connects++;
        }

        close(sock);
    }

    if (successful_connects > 0) {
        double avg_time = total_time / successful_connects;

        if (avg_time < 50) {
            profile->ttl_initial = 64;  
            profile->window_size = 5840;
        } else if (avg_time > 200) {
            profile->ttl_initial = 128; 
            profile->window_size = 8192;
        } else {
            profile->ttl_initial = 64;  
            profile->window_size = 65535;
        }
    }

    return successful_connects > 0 ? 0 : -1;
}

void craft_probe_packet(char *packet, const char *target, int port) {
    memset(packet, 0, 4096);

    ip_header_t *ip = (ip_header_t*)packet;
    ip->version_ihl = 0x45;
    ip->tos = 0;
    ip->tot_len = htons(60);
    ip->id = htons(rand() % 65535);
    ip->frag_off = htons(0x4000); 
    ip->ttl = 64;
    ip->protocol = IPPROTO_TCP;
    ip->saddr = inet_addr("127.0.0.1"); 
    ip->daddr = inet_addr(target);

    tcp_header_t *tcp = (tcp_header_t*)(packet + sizeof(ip_header_t));
    tcp->source = htons(rand() % 1000 + 30000);
    tcp->dest = htons(port);
    tcp->seq = htonl(rand());
    tcp->ack_seq = 0;
    tcp->doff = 10; 
    tcp->syn = 1;
    tcp->window = htons(65535);

    unsigned char *options = (unsigned char*)(tcp + 1);
    int opt_pos = 0;

    options[opt_pos++] = 2; 
    options[opt_pos++] = 4; 
    *(unsigned short*)(options + opt_pos) = htons(1460);
    opt_pos += 2;

    options[opt_pos++] = 3; 
    options[opt_pos++] = 3; 
    options[opt_pos++] = 7; 

    options[opt_pos++] = 4; 
    options[opt_pos++] = 2; 

    options[opt_pos++] = 8; 
    options[opt_pos++] = 10; 
    *(unsigned int*)(options + opt_pos) = htonl(time(NULL));
    opt_pos += 4;
    *(unsigned int*)(options + opt_pos) = 0;
    opt_pos += 4;

    while (opt_pos < 20) {
        options[opt_pos++] = 1; 
    }
}

void parse_tcp_response(const char *response, tcp_stack_profile_t *profile) {
    ip_header_t *ip = (ip_header_t*)response;
    tcp_header_t *tcp = (tcp_header_t*)(response + (ip->version_ihl & 0x0F) * 4);

    profile->ttl_initial = ip->ttl;
    profile->window_size = ntohs(tcp->window);

    unsigned char *options = (unsigned char*)(tcp + 1);
    int options_len = (tcp->doff * 4) - sizeof(tcp_header_t);
    int pos = 0;

    profile->tcp_options_count = 0;

    while (pos < options_len && profile->tcp_options_count < 10) {
        unsigned char opt_type = options[pos];

        if (opt_type == 0) break; 
        if (opt_type == 1) { 
            pos++;
            continue;
        }

        unsigned char opt_len = options[pos + 1];
        if (opt_len < 2 || pos + opt_len > options_len) break;

        profile->tcp_options_order[profile->tcp_options_count++] = opt_type;

        switch (opt_type) {
            case 2: 
                if (opt_len == 4) {
                    profile->mss_value = ntohs(*(unsigned short*)(options + pos + 2));
                }
                break;
            case 3: 
                if (opt_len == 3) {
                    profile->window_scale = options[pos + 2];
                }
                break;
            case 4: 
                profile->sack_enabled = 1;
                break;
            case 8: 
                profile->timestamp_enabled = 1;
                break;
        }

        pos += opt_len;
    }
}

int collect_service_banners(const char *target, char *banners) {
    strcpy(banners, "");

    int common_ports[] = {21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 3389};
    int port_count = sizeof(common_ports) / sizeof(common_ports[0]);

    for (int i = 0; i < port_count; i++) {
        char banner[512];
        if (banner_grab(target, common_ports[i], banner, sizeof(banner)) == 0) {
            char port_banner[600];
            snprintf(port_banner, sizeof(port_banner), "%d:%s;", common_ports[i], banner);

            if (strlen(banners) + strlen(port_banner) < 2000) {
                strcat(banners, port_banner);
            }
        }
    }

    return strlen(banners) > 0 ? 0 : -1;
}

int analyze_http_server(const char *target, char *fingerprint) {
    strcpy(fingerprint, "");

    int http_ports[] = {80, 443, 8080, 8443};
    int port_count = sizeof(http_ports) / sizeof(http_ports[0]);

    for (int i = 0; i < port_count; i++) {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) continue;

        struct sockaddr_in addr;
        addr.sin_family = AF_INET;
        addr.sin_port = htons(http_ports[i]);
        addr.sin_addr.s_addr = inet_addr(target);

        struct timeval timeout = {5, 0};
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

        if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) == 0) {
            char request[] = "HEAD / HTTP/1.1\r\nHost: ";
            send(sock, request, strlen(request), 0);
            send(sock, target, strlen(target), 0);
            send(sock, "\r\nUser-Agent: Mozilla/5.0\r\n\r\n", 29, 0);

            char response[2048];
            int bytes = recv(sock, response, sizeof(response) - 1, 0);

            if (bytes > 0) {
                response[bytes] = '\0';

                char *server_line = strstr(response, "Server:");
                if (server_line) {
                    char *end = strstr(server_line, "\r\n");
                    if (end) {
                        int len = end - server_line;
                        if (len > 0 && len < 400) {
                            strncat(fingerprint, server_line, len);
                            strcat(fingerprint, ";");
                        }
                    }
                }
            }
        }

        close(sock);
    }

    return strlen(fingerprint) > 0 ? 0 : -1;
}

int collect_ssh_banner(const char *target, char *banner) {
    strcpy(banner, "");

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return -1;

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(22);
    addr.sin_addr.s_addr = inet_addr(target);

    struct timeval timeout = {5, 0};
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) == 0) {
        char response[256];
        int bytes = recv(sock, response, sizeof(response) - 1, 0);

        if (bytes > 0) {
            response[bytes] = '\0';

            char *newline = strchr(response, '\r');
            if (newline) *newline = '\0';
            newline = strchr(response, '\n');
            if (newline) *newline = '\0';

            strcpy(banner, response);
        }
    }

    close(sock);
    return strlen(banner) > 0 ? 0 : -1;
}

int analyze_icmp_responses(const char *target) {
    int sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (sock < 0) {
        return -1; 
    }

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr(target);

    char packet[64];
    memset(packet, 0, sizeof(packet));

    struct icmp {
        unsigned char type;
        unsigned char code;
        unsigned short checksum;
        unsigned short id;
        unsigned short sequence;
        char data[56];
    } *icmp_hdr = (struct icmp*)packet;

    icmp_hdr->type = 8; 
    icmp_hdr->code = 0;
    icmp_hdr->id = htons(getpid());
    icmp_hdr->sequence = htons(1);

    icmp_hdr->checksum = 0;
    icmp_hdr->checksum = checksum(packet, sizeof(packet));

    sendto(sock, packet, sizeof(packet), 0, (struct sockaddr*)&addr, sizeof(addr));

    char response[1024];
    struct sockaddr_in from;
    socklen_t from_len = sizeof(from);

    struct timeval timeout = {3, 0};
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    int bytes = recvfrom(sock, response, sizeof(response), 0,
                        (struct sockaddr*)&from, &from_len);

    close(sock);

    if (bytes > 0) {
        ip_header_t *ip = (ip_header_t*)response;
        return ip->ttl; 
    }

    return -1;
}

double analyze_port_timing(const char *target) {
    struct timespec start, end;
    double total_time = 0;
    int measurements = 0;

    int test_ports[] = {22, 23, 80, 443, 3389};
    int port_count = sizeof(test_ports) / sizeof(test_ports[0]);

    for (int i = 0; i < port_count; i++) {
        clock_gettime(CLOCK_MONOTONIC, &start);

        tcp_connect_scan(target, test_ports[i], 1000);

        clock_gettime(CLOCK_MONOTONIC, &end);

        double elapsed = (end.tv_sec - start.tv_sec) * 1000.0 +
                        (end.tv_nsec - start.tv_nsec) / 1000000.0;

        total_time += elapsed;
        measurements++;
    }

    return measurements > 0 ? total_time / measurements : 0.0;
}

int calculate_match_score(tcp_stack_profile_t *detected,
                         os_signature_database_t *signature,
                         const char *service_banners,
                         const char *http_fingerprint,
                         const char *ssh_banner) {
    int score = 0;

    int ttl_diff = abs(detected->ttl_initial - signature->tcp_profile.ttl_initial);
    if (ttl_diff == 0) score += 25;
    else if (ttl_diff <= 2) score += 20;
    else if (ttl_diff <= 5) score += 15;
    else if (ttl_diff <= 10) score += 10;

    int win_diff = abs(detected->window_size - signature->tcp_profile.window_size);
    if (win_diff == 0) score += 20;
    else if (win_diff <= 1000) score += 15;
    else if (win_diff <= 5000) score += 10;
    else if (win_diff <= 10000) score += 5;

    int option_matches = 0;
    for (int i = 0; i < detected->tcp_options_count && i < signature->tcp_profile.tcp_options_count; i++) {
        if (detected->tcp_options_order[i] == signature->tcp_profile.tcp_options_order[i]) {
            option_matches++;
        }
    }
    score += (option_matches * 20) / (signature->tcp_profile.tcp_options_count + 1);

    if (strlen(service_banners) > 0 && strstr(service_banners, signature->service_versions)) {
        score += 15;
    }

    if (strlen(http_fingerprint) > 0 && strstr(http_fingerprint, signature->http_server_patterns)) {
        score += 10;
    }

    if (strlen(ssh_banner) > 0 && strstr(ssh_banner, signature->ssh_banner_patterns)) {
        score += 10;
    }

    return score;
}

void estimate_uptime(const char *target, char *uptime) {
    strcpy(uptime, "Unknown");



    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock >= 0) {
        struct sockaddr_in addr;
        addr.sin_family = AF_INET;
        addr.sin_port = htons(161);
        addr.sin_addr.s_addr = inet_addr(target);

        unsigned char snmp_request[] = {
            0x30, 0x29, 0x02, 0x01, 0x00, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63,
            0xa0, 0x1c, 0x02, 0x04, 0x00, 0x00, 0x00, 0x01, 0x02, 0x01, 0x00, 0x30, 0x0e,
            0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x03, 0x00, 0x05, 0x00
        };

        if (sendto(sock, snmp_request, sizeof(snmp_request), 0,
                  (struct sockaddr*)&addr, sizeof(addr)) > 0) {

            char response[512];
            struct timeval tv = {2, 0};
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

            if (recv(sock, response, sizeof(response), 0) > 0) {
                strcpy(uptime, "Available via SNMP");
            }
        }

        close(sock);
    }

}

void detect_timezone(const char *target, char *timezone) {
    strcpy(timezone, "Unknown");

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return;

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(80);
    addr.sin_addr.s_addr = inet_addr(target);

    struct timeval timeout = {5, 0};
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) == 0) {
        char request[] = "HEAD / HTTP/1.1\r\nHost: ";
        send(sock, request, strlen(request), 0);
        send(sock, target, strlen(target), 0);
        send(sock, "\r\n\r\n", 4, 0);

        char response[1024];
        int bytes = recv(sock, response, sizeof(response) - 1, 0);

        if (bytes > 0) {
            response[bytes] = '\0';

            char *date_header = strstr(response, "Date:");
            if (date_header) {
                char *end = strstr(date_header, "\r\n");
                if (end) {
                    char *tz_start = strstr(date_header, "GMT");
                    if (tz_start) {
                        strcpy(timezone, "GMT/UTC");
                    } else {
                        strcpy(timezone, "Non-GMT");
                    }
                }
            }
        }
    }

    close(sock);
}

void analyze_network_path(const char *target, comprehensive_os_result_t *result) {
    (void)result;

    printf("[*] Analyzing network path to %s\n", target);

    for (int ttl = 1; ttl <= 15; ttl++) {
        int sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
        if (sock < 0) break;

        setsockopt(sock, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl));

        struct sockaddr_in addr;
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = inet_addr(target);

        char packet[64];
        memset(packet, 0, sizeof(packet));

        sendto(sock, packet, sizeof(packet), 0, (struct sockaddr*)&addr, sizeof(addr));

        char response[512];
        struct sockaddr_in from;
        socklen_t from_len = sizeof(from);

        struct timeval timeout = {2, 0};
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

        int bytes = recvfrom(sock, response, sizeof(response), 0,
                           (struct sockaddr*)&from, &from_len);

        if (bytes > 0) {
            if (from.sin_addr.s_addr == inet_addr(target)) {
                printf("[*] Target reached at hop %d\n", ttl);
                break;
            }
        }

        close(sock);
    }
}

int get_local_system_info(comprehensive_os_result_t *result) {
    struct utsname sys_info;

    if (uname(&sys_info) == 0) {
        strcpy(result->os_family, sys_info.sysname);
        strcpy(result->os_version, sys_info.release);
        strcpy(result->kernel_version, sys_info.version);
        strcpy(result->architecture, sys_info.machine);
        result->confidence_score = 100;
        strcpy(result->detection_method, "Local system call");
        return 0;
    }

    return -1;
}

void print_os_detection_results(comprehensive_os_result_t *result) {
    printf("\n[*] OS Detection Results:\n");
    printf("    OS Family: %s\n", result->os_family);
    printf("    Version: %s\n", result->os_version);
    printf("    Architecture: %s\n", result->architecture);
    printf("    Confidence: %d%%\n", result->confidence_score);
    printf("    Detection Method: %s\n", result->detection_method);
    printf("    TCP Stack: %s\n", result->tcp_stack_fingerprint);
    printf("    Estimated Uptime: %s\n", result->uptime_estimate);
    printf("    Timezone: %s\n", result->timezone);
}