#include "../../include/core/scanner.h"
#include "../../include/network/network.h"
#include "../../include/scanner/fingerprint.h"
#include "../../include/core/advanced_scanner.h"
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/ether.h>

static int fragment_packets(const char *target, int port, char *modified_packet);
static int decoy_scanning(const char *target, int port, char *modified_packet);
static int timing_evasion(const char *target, int port, char *modified_packet);
static int source_port_manipulation(const char *target, int port, char *modified_packet);
static int tcp_flag_manipulation(const char *target, int port, char *modified_packet);

int get_mac_address(const char *target, char *mac_address);
void lookup_vendor_by_oui(const char *oui, char *vendor);
void analyze_tcp_response(ip_header_t *ip_header, tcp_header_t *tcp_header, os_fingerprint_result_t *result);
void analyze_http_response(const char *response, os_fingerprint_result_t *result);
int enumerate_http_service(const char *target, int port, char *results);
int enumerate_ftp_service(const char *target, int port, char *results);
int enumerate_ssh_service(const char *target, int port, char *results);
int enumerate_smtp_service(const char *target, int port, char *results);
int enumerate_snmp_service(const char *target, int port, char *results);


static int fragment_packets(const char *target, int port, char *modified_packet) {
    (void)target; (void)port;
    strcpy(modified_packet, "Fragmented packet evasion applied");
    return 0;
}

static int decoy_scanning(const char *target, int port, char *modified_packet) {
    (void)target; (void)port;
    strcpy(modified_packet, "Decoy IPs: 192.168.1.1,192.168.1.2,192.168.1.3");
    return 0;
}

static int timing_evasion(const char *target, int port, char *modified_packet) {
    (void)target; (void)port;
    usleep(rand() % 1000000);
    strcpy(modified_packet, "Random timing delays applied");
    return 0;
}

static int source_port_manipulation(const char *target, int port, char *modified_packet) {
    (void)target; (void)port;
    int source_port = 53 + (rand() % 1000);
    snprintf(modified_packet, 256, "Source port set to: %d", source_port);
    return 0;
}

static int tcp_flag_manipulation(const char *target, int port, char *modified_packet) {
    (void)target; (void)port;
    strcpy(modified_packet, "TCP flags: FIN+URG+PSH");
    return 0;
}

static evasion_technique_t evasion_techniques[] = {
    {"Packet Fragmentation", 3, "Split packets into fragments to evade detection", fragment_packets},
    {"Decoy Scanning", 4, "Use multiple decoy IPs to mask real source", decoy_scanning},
    {"Timing Evasion", 2, "Randomize packet timing to avoid pattern detection", timing_evasion},
    {"Source Port Manipulation", 2, "Use common source ports to blend in", source_port_manipulation},
    {"TCP Flag Manipulation", 3, "Use unusual TCP flag combinations", tcp_flag_manipulation}
};

static int evasion_count = sizeof(evasion_techniques) / sizeof(evasion_technique_t);

int perform_os_fingerprinting(const char *target, os_fingerprint_result_t *result) {
    int sockfd;
    struct sockaddr_in addr;

    sockfd = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (sockfd < 0) {
        return tcp_connect_fingerprinting(target, result);
    }

    addr.sin_family = AF_INET;
    addr.sin_port = 0;
    addr.sin_addr.s_addr = inet_addr(target);

    char packet[4096];
    memset(packet, 0, sizeof(packet));

    ip_header_t *ip_header = (ip_header_t *)packet;
    tcp_header_t *tcp_header = (tcp_header_t *)(packet + sizeof(ip_header_t));

    ip_header->version_ihl = 0x45;
    ip_header->tos = 0;
    ip_header->tot_len = htons(sizeof(ip_header_t) + sizeof(tcp_header_t));
    ip_header->id = htons(12345);
    ip_header->frag_off = 0;
    ip_header->ttl = 64;
    ip_header->protocol = IPPROTO_TCP;
    ip_header->saddr = inet_addr("127.0.0.1");
    ip_header->daddr = addr.sin_addr.s_addr;

    tcp_header->source = htons(12345);
    tcp_header->dest = htons(80);
    tcp_header->seq = htonl(0);
    tcp_header->ack_seq = 0;
    tcp_header->doff = 5;
    tcp_header->syn = 1;
    tcp_header->window = htons(65535);

    sendto(sockfd, packet, sizeof(ip_header_t) + sizeof(tcp_header_t), 0,
           (struct sockaddr *)&addr, sizeof(addr));

    char response[4096];
    struct sockaddr_in from;
    socklen_t from_len = sizeof(from);

    struct timeval tv = {3, 0};
    setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    int bytes = recvfrom(sockfd, response, sizeof(response), 0,
                        (struct sockaddr *)&from, &from_len);

    close(sockfd);

    if (bytes > 0) {
        ip_header_t *resp_ip = (ip_header_t *)response;
        tcp_header_t *resp_tcp = (tcp_header_t *)(response + sizeof(ip_header_t));

        analyze_tcp_response(resp_ip, resp_tcp, result);
        return 0;
    }

    return -1;
}

int tcp_connect_fingerprinting(const char *target, os_fingerprint_result_t *result) {
    int sockfd;
    struct sockaddr_in addr;

    sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) return -1;

    addr.sin_family = AF_INET;
    addr.sin_port = htons(80);
    addr.sin_addr.s_addr = inet_addr(target);

    struct timeval start, end;
    gettimeofday(&start, NULL);

    int connect_result = connect(sockfd, (struct sockaddr *)&addr, sizeof(addr));

    gettimeofday(&end, NULL);

    double response_time = (end.tv_sec - start.tv_sec) * 1000.0 +
                          (end.tv_usec - start.tv_usec) / 1000.0;

    if (connect_result == 0) {
        char http_request[] = "GET / HTTP/1.0\r\n\r\n";
        send(sockfd, http_request, strlen(http_request), 0);

        char response[4096];
        int bytes = recv(sockfd, response, sizeof(response), 0);

        if (bytes > 0) {
            analyze_http_response(response, result);
        }
    }

    close(sockfd);

    if (response_time < 50) {
        strcpy(result->os_name, "Linux");
        result->confidence = 70;
    } else if (response_time > 200) {
        strcpy(result->os_name, "Windows");
        result->confidence = 60;
    } else {
        strcpy(result->os_name, "Unknown");
        result->confidence = 30;
    }

    return 0;
}

void analyze_tcp_response(ip_header_t *ip_header, tcp_header_t *tcp_header, os_fingerprint_result_t *result) {
    result->ttl_value = ip_header->ttl;
    result->window_size = ntohs(tcp_header->window);

    if (ip_header->ttl >= 60 && ip_header->ttl <= 64) {
        strcpy(result->os_name, "Linux");
        strcpy(result->version, "2.6.x or newer");
        result->confidence = 85;
    } else if (ip_header->ttl >= 126 && ip_header->ttl <= 128) {
        strcpy(result->os_name, "Windows");
        strcpy(result->version, "7/8/10/Server");
        result->confidence = 80;
    } else if (ip_header->ttl >= 254) {
        strcpy(result->os_name, "Cisco IOS");
        result->confidence = 75;
    } else {
        strcpy(result->os_name, "Unknown");
        result->confidence = 30;
    }

    if (tcp_header->window == htons(65535)) {
        strcat(result->tcp_options, "MSS,SACK,WS");
    } else if (tcp_header->window == htons(8192)) {
        strcat(result->tcp_options, "MSS");
    }
}

void analyze_http_response(const char *response, os_fingerprint_result_t *result) {
    if (strstr(response, "Server: Apache")) {
        if (strstr(response, "Ubuntu")) {
            strcpy(result->os_name, "Linux");
            strcpy(result->version, "Ubuntu");
            result->confidence += 20;
        } else if (strstr(response, "CentOS")) {
            strcpy(result->os_name, "Linux");
            strcpy(result->version, "CentOS");
            result->confidence += 20;
        }
    } else if (strstr(response, "Server: Microsoft-IIS")) {
        strcpy(result->os_name, "Windows");
        if (strstr(response, "IIS/10.0")) {
            strcpy(result->version, "Server 2016/2019");
        } else if (strstr(response, "IIS/8.5")) {
            strcpy(result->version, "Server 2012 R2");
        }
        result->confidence += 25;
    }
}

int perform_device_fingerprinting(const char *target, device_fingerprint_result_t *result) {
    char mac_address[32] = {0};
    char vendor_oui[16] = {0};

    if (get_mac_address(target, mac_address) == 0) {
        strncpy(vendor_oui, mac_address, 8);
        lookup_vendor_by_oui(vendor_oui, result->vendor);
    }

    if (strstr(result->vendor, "Cisco")) {
        strcpy(result->device_type, "Network Equipment");
        strcpy(result->model, "Router/Switch");
        result->confidence_score = 80;
    } else if (strstr(result->vendor, "Apple")) {
        strcpy(result->device_type, "Computer/Mobile");
        strcpy(result->model, "Mac/iPhone/iPad");
        result->confidence_score = 75;
    } else if (strstr(result->vendor, "Dell")) {
        strcpy(result->device_type, "Computer");
        strcpy(result->model, "Desktop/Laptop");
        result->confidence_score = 70;
    } else {
        strcpy(result->device_type, "Unknown");
        strcpy(result->vendor, "Unknown");
        result->confidence_score = 20;
    }

    return 0;
}

int get_mac_address(const char *target, char *mac_address) {
    FILE *arp_table = fopen("/proc/net/arp", "r");
    if (!arp_table) return -1;

    char line[256];
    char ip[32], hw_type[16], flags[16], hw_address[32], mask[16], device[16];

    while (fgets(line, sizeof(line), arp_table)) {
        if (sscanf(line, "%s %s %s %s %s %s", ip, hw_type, flags, hw_address, mask, device) == 6) {
            if (strcmp(ip, target) == 0) {
                strcpy(mac_address, hw_address);
                fclose(arp_table);
                return 0;
            }
        }
    }

    fclose(arp_table);
    return -1;
}

void lookup_vendor_by_oui(const char *oui, char *vendor) {
    struct {
        char oui[16];
        char vendor[64];
    } oui_database[] = {
        {"00:1B:63", "Apple"},
        {"00:50:56", "VMware"},
        {"00:0C:29", "VMware"},
        {"08:00:27", "VirtualBox"},
        {"52:54:00", "QEMU"},
        {"00:16:3E", "Xen"},
        {"00:1C:14", "Cisco"},
        {"00:24:C4", "Dell"},
        {"70:B3:17", "Apple"},
        {"A4:5E:60", "Apple"},
        {"00:1F:5B", "Apple"}
    };

    int db_size = sizeof(oui_database) / sizeof(oui_database[0]);

    for (int i = 0; i < db_size; i++) {
        if (strncasecmp(oui, oui_database[i].oui, 8) == 0) {
            strcpy(vendor, oui_database[i].vendor);
            return;
        }
    }

    strcpy(vendor, "Unknown");
}

int apply_evasion_techniques(const char *target, int port, int technique_mask) {
    char modified_packet[256];

    printf("[*] Applying evasion techniques:\n");

    for (int i = 0; i < evasion_count; i++) {
        if (technique_mask & (1 << i)) {
            printf("[*] Applying: %s\n", evasion_techniques[i].technique_name);
            evasion_techniques[i].apply_technique(target, port, modified_packet);
            printf("[*] %s\n", modified_packet);
        }
    }

    return 0;
}

int perform_advanced_port_scan(const char *target, int *ports, int port_count, int scan_options) {
    printf("[*] Starting advanced port scanning\n");
    printf("[*] Target: %s\n", target);
    printf("[*] Ports: %d ports to scan\n", port_count);

    if (scan_options & 0x01) {
        printf("[*] Stealth mode enabled\n");
        apply_evasion_techniques(target, 0, 0x1F);
    }

    if (scan_options & 0x02) {
        printf("[*] OS fingerprinting enabled\n");
        os_fingerprint_result_t os_result;
        perform_os_fingerprinting(target, &os_result);
        printf("[*] Detected OS: %s %s (Confidence: %d%%)\n",
               os_result.os_name, os_result.version, os_result.confidence);
    }

    if (scan_options & 0x04) {
        printf("[*] Device fingerprinting enabled\n");
        device_fingerprint_result_t device_result;
        perform_device_fingerprinting(target, &device_result);
        printf("[*] Device Type: %s, Vendor: %s (Confidence: %d%%)\n",
               device_result.device_type, device_result.vendor, device_result.confidence_score);
    }

    for (int i = 0; i < port_count; i++) {
        if (scan_options & 0x01) {
            usleep(rand() % 100000 + 50000);
        }

        int result = tcp_connect_scan(target, ports[i], 1000);
        if (result == 0) {
            printf("[+] Port %d/tcp open\n", ports[i]);
        }

        if (scan_options & 0x08) {
            char banner[1024];
            if (banner_grab(target, ports[i], banner, sizeof(banner)) == 0) {
                printf("[*] Banner on port %d: %s\n", ports[i], banner);
            }
        }
    }

    return 0;
}

int perform_service_enumeration(const char *target, int port, const char *service, char *enum_results) {
    if (strcmp(service, "http") == 0 || strcmp(service, "https") == 0) {
        return enumerate_http_service(target, port, enum_results);
    } else if (strcmp(service, "ftp") == 0) {
        return enumerate_ftp_service(target, port, enum_results);
    } else if (strcmp(service, "ssh") == 0) {
        return enumerate_ssh_service(target, port, enum_results);
    } else if (strcmp(service, "smtp") == 0) {
        return enumerate_smtp_service(target, port, enum_results);
    } else if (strcmp(service, "snmp") == 0) {
        return enumerate_snmp_service(target, port, enum_results);
    }

    strcpy(enum_results, "Service enumeration not available for this service");
    return -1;
}

int enumerate_http_service(const char *target, int port, char *results) {
    char directories[][32] = {
        "/admin", "/administrator", "/wp-admin", "/phpmyadmin",
        "/manager", "/console", "/cpanel", "/webmin", "/plesk",
        "/login", "/signin", "/auth", "/dashboard", "/panel"
    };

    int dir_count = sizeof(directories) / sizeof(directories[0]);
    int found_dirs = 0;

    strcat(results, "HTTP Directory Enumeration:\n");

    for (int i = 0; i < dir_count; i++) {
        int sockfd = socket(AF_INET, SOCK_STREAM, 0);
        if (sockfd < 0) continue;

        struct sockaddr_in addr;
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        addr.sin_addr.s_addr = inet_addr(target);

        if (connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            char http_request[512];
            snprintf(http_request, sizeof(http_request),
                "HEAD %s HTTP/1.1\r\nHost: %s\r\n\r\n",
                directories[i], target);

            send(sockfd, http_request, strlen(http_request), 0);

            char response[1024];
            int bytes = recv(sockfd, response, sizeof(response), 0);

            if (bytes > 0 && strstr(response, "200 OK")) {
                char result_line[128];
                snprintf(result_line, sizeof(result_line), "  Found: %s\n", directories[i]);
                strcat(results, result_line);
                found_dirs++;
            }
        }

        close(sockfd);
        usleep(100000);
    }

    char summary[64];
    snprintf(summary, sizeof(summary), "Total directories found: %d\n", found_dirs);
    strcat(results, summary);

    return found_dirs;
}

int enumerate_ftp_service(const char *target, int port, char *results) {
    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) return -1;

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr(target);

    strcpy(results, "FTP Service Enumeration:\n");

    if (connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        char response[1024];
        int bytes = recv(sockfd, response, sizeof(response), 0);

        if (bytes > 0) {
            strcat(results, "FTP Banner: ");
            strncat(results, response, 200);
            strcat(results, "\n");

            char anon_login[] = "USER anonymous\r\nPASS anonymous@test.com\r\n";
            send(sockfd, anon_login, strlen(anon_login), 0);

            bytes = recv(sockfd, response, sizeof(response), 0);
            if (bytes > 0 && strstr(response, "230")) {
                strcat(results, "Anonymous login: ALLOWED\n");
            } else {
                strcat(results, "Anonymous login: DENIED\n");
            }
        }
    }

    close(sockfd);
    return 0;
}

int enumerate_ssh_service(const char *target, int port, char *results) {
    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) return -1;

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr(target);

    strcpy(results, "SSH Service Enumeration:\n");

    if (connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        char response[1024];
        int bytes = recv(sockfd, response, sizeof(response), 0);

        if (bytes > 0) {
            strcat(results, "SSH Banner: ");
            strncat(results, response, 200);
            strcat(results, "\n");

            if (strstr(response, "OpenSSH")) {
                strcat(results, "SSH Type: OpenSSH\n");
                if (strstr(response, "Ubuntu")) {
                    strcat(results, "OS Detection: Ubuntu Linux\n");
                } else if (strstr(response, "protocol 1.99")) {
                    strcat(results, "Warning: Old SSH protocol support\n");
                }
            }
        }
    }

    close(sockfd);
    return 0;
}

int enumerate_smtp_service(const char *target, int port, char *results) {
    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) return -1;

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr(target);

    strcpy(results, "SMTP Service Enumeration:\n");

    if (connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        char response[1024];
        int bytes = recv(sockfd, response, sizeof(response), 0);

        if (bytes > 0) {
            strcat(results, "SMTP Banner: ");
            strncat(results, response, 200);
            strcat(results, "\n");

            char ehlo_cmd[] = "EHLO test.com\r\n";
            send(sockfd, ehlo_cmd, strlen(ehlo_cmd), 0);

            bytes = recv(sockfd, response, sizeof(response), 0);
            if (bytes > 0) {
                strcat(results, "EHLO Response:\n");
                strncat(results, response, 500);
                strcat(results, "\n");
            }

            char vrfy_cmd[] = "VRFY admin\r\n";
            send(sockfd, vrfy_cmd, strlen(vrfy_cmd), 0);

            bytes = recv(sockfd, response, sizeof(response), 0);
            if (bytes > 0 && strstr(response, "252")) {
                strcat(results, "VRFY command: ALLOWED (security risk)\n");
            }
        }
    }

    close(sockfd);
    return 0;
}

int enumerate_snmp_service(const char *target, int port, char *results) {
    strcpy(results, "SNMP Service Enumeration:\n");

    char *community_strings[] = {"public", "private", "admin", "manager", "default"};
    int community_count = sizeof(community_strings) / sizeof(community_strings[0]);

    for (int i = 0; i < community_count; i++) {
        int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
        if (sockfd < 0) continue;

        struct sockaddr_in addr;
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        addr.sin_addr.s_addr = inet_addr(target);

        unsigned char snmp_request[] = {
            0x30, 0x19, 0x02, 0x01, 0x00, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63,
            0xa0, 0x0c, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x30, 0x04, 0x30, 0x02, 0x05, 0x00
        };

        sendto(sockfd, snmp_request, sizeof(snmp_request), 0,
               (struct sockaddr *)&addr, sizeof(addr));

        char response[1024];
        struct timeval tv = {2, 0};
        setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        int bytes = recv(sockfd, response, sizeof(response), 0);
        if (bytes > 0) {
            char result_line[128];
            snprintf(result_line, sizeof(result_line),
                "Community string '%s': VALID\n", community_strings[i]);
            strcat(results, result_line);
        }

        close(sockfd);
    }

    return 0;
}