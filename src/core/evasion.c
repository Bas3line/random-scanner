#include "../../include/core/evasion.h"
#include <sys/random.h>
#include <fcntl.h>
#include <unistd.h>
#include <netinet/ip_icmp.h>

#ifndef ICMP_ECHO
#define ICMP_ECHO 8
#endif

int get_ip_id(const char *target);

static evasion_stats_t global_evasion_stats;

const char *default_user_agents[] = {
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:91.0) Gecko/20100101",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:91.0) Gecko/20100101",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:91.0) Gecko/20100101",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 14_7_1 like Mac OS X) AppleWebKit/605.1.15",
    "Mozilla/5.0 (Android 11; Mobile; rv:91.0) Gecko/91.0 Firefox/91.0"
};

const char *common_decoys[] = {
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "208.67.222.222",
    "9.9.9.9", "149.112.112.112", "64.6.64.6", "208.67.220.220"
};

int init_evasion_system(evasion_config_t *config) {
    memset(config, 0, sizeof(evasion_config_t));
    memset(&global_evasion_stats, 0, sizeof(evasion_stats_t));

    config->timing_config.timing_template = TIMING_NORMAL;
    config->timing_config.min_rtt_timeout = 100;
    config->timing_config.max_rtt_timeout = 10000;
    config->timing_config.initial_rtt_timeout = 1000;
    config->timing_config.max_retries = 3;
    config->timing_config.host_timeout = 30000;
    config->timing_config.scan_delay = 0;
    config->timing_config.max_scan_delay = 1000;
    config->timing_config.parallelism = 1.0;

    config->frag_config.frag_type = FRAGMENTATION_NONE;
    config->frag_config.fragment_size = 8;

    strcpy(config->packet_config.source_ip, "0.0.0.0");
    config->packet_config.source_port = 0;
    config->packet_config.randomize_source_port = 1;
    config->packet_config.ttl_value = 64;

    config->proxy_config.proxy_timeout = 10000;

    for (int i = 0; i < 8 && i < MAX_USER_AGENTS; i++) {
        strcpy(config->http_config.user_agents[i], default_user_agents[i]);
        config->http_config.user_agent_count++;
    }
    config->http_config.use_random_user_agent = 1;

    config->scan_methods[0] = SCAN_METHOD_TCP_SYN;
    config->scan_method_count = 1;

    config->anti_firewall_techniques = 1;
    config->anti_ids_techniques = 1;
    config->verbose_logging = 0;

    strcpy(config->log_file, "evasion.log");
    config->scan_start_time = time(NULL);

    printf("[*] Evasion system initialized\n");
    return 0;
}

int configure_timing_evasion(evasion_config_t *config, timing_template_t template) {
    config->timing_config.timing_template = template;

    switch (template) {
        case TIMING_PARANOID:
            config->timing_config.min_rtt_timeout = 5000;
            config->timing_config.max_rtt_timeout = 15000;
            config->timing_config.initial_rtt_timeout = 10000;
            config->timing_config.max_retries = 2;
            config->timing_config.host_timeout = 300000;
            config->timing_config.scan_delay = 5000;
            config->timing_config.max_scan_delay = 10000;
            config->timing_config.parallelism = 0.1;
            break;

        case TIMING_SNEAKY:
            config->timing_config.min_rtt_timeout = 2000;
            config->timing_config.max_rtt_timeout = 10000;
            config->timing_config.initial_rtt_timeout = 5000;
            config->timing_config.max_retries = 2;
            config->timing_config.host_timeout = 180000;
            config->timing_config.scan_delay = 1000;
            config->timing_config.max_scan_delay = 5000;
            config->timing_config.parallelism = 0.3;
            break;

        case TIMING_POLITE:
            config->timing_config.min_rtt_timeout = 1000;
            config->timing_config.max_rtt_timeout = 10000;
            config->timing_config.initial_rtt_timeout = 2000;
            config->timing_config.max_retries = 3;
            config->timing_config.host_timeout = 120000;
            config->timing_config.scan_delay = 400;
            config->timing_config.max_scan_delay = 1000;
            config->timing_config.parallelism = 0.6;
            break;

        case TIMING_NORMAL:
            config->timing_config.min_rtt_timeout = 100;
            config->timing_config.max_rtt_timeout = 10000;
            config->timing_config.initial_rtt_timeout = 1000;
            config->timing_config.max_retries = 3;
            config->timing_config.host_timeout = 30000;
            config->timing_config.scan_delay = 0;
            config->timing_config.max_scan_delay = 1000;
            config->timing_config.parallelism = 1.0;
            break;

        case TIMING_AGGRESSIVE:
            config->timing_config.min_rtt_timeout = 50;
            config->timing_config.max_rtt_timeout = 1250;
            config->timing_config.initial_rtt_timeout = 500;
            config->timing_config.max_retries = 6;
            config->timing_config.host_timeout = 15000;
            config->timing_config.scan_delay = 0;
            config->timing_config.max_scan_delay = 10;
            config->timing_config.parallelism = 2.0;
            break;

        case TIMING_INSANE:
            config->timing_config.min_rtt_timeout = 5;
            config->timing_config.max_rtt_timeout = 300;
            config->timing_config.initial_rtt_timeout = 250;
            config->timing_config.max_retries = 10;
            config->timing_config.host_timeout = 5000;
            config->timing_config.scan_delay = 0;
            config->timing_config.max_scan_delay = 5;
            config->timing_config.parallelism = 5.0;
            break;
    }

    printf("[*] Timing template set to %d\n", template);
    return 0;
}

int setup_decoy_scanning(evasion_config_t *config, const char *decoy_list) {
    config->decoy_config.decoy_count = 0;
    config->decoy_config.randomize_order = 1;

    if (decoy_list == NULL) {
        for (int i = 0; i < 6 && config->decoy_config.decoy_count < MAX_DECOYS; i++) {
            strcpy(config->decoy_config.decoy_ips[config->decoy_config.decoy_count],
                   common_decoys[i]);
            config->decoy_config.decoy_count++;
        }
    } else {
        char *decoys = strdup(decoy_list);
        char *token = strtok(decoys, ",");

        while (token && config->decoy_config.decoy_count < MAX_DECOYS) {
            while (*token == ' ') token++;
            strcpy(config->decoy_config.decoy_ips[config->decoy_config.decoy_count], token);
            config->decoy_config.decoy_count++;
            token = strtok(NULL, ",");
        }

        free(decoys);
    }

    config->decoy_config.real_ip_position = rand() % (config->decoy_config.decoy_count + 1);

    printf("[*] Decoy scanning configured with %d decoys\n", config->decoy_config.decoy_count);
    return 0;
}

int configure_fragmentation(evasion_config_t *config, fragmentation_type_t type, int size) {
    config->frag_config.frag_type = type;
    config->frag_config.fragment_size = size;

    switch (type) {
        case FRAGMENTATION_8_BYTES:
            config->frag_config.fragment_size = 8;
            break;
        case FRAGMENTATION_16_BYTES:
            config->frag_config.fragment_size = 16;
            break;
        case FRAGMENTATION_24_BYTES:
            config->frag_config.fragment_size = 24;
            break;
        case FRAGMENTATION_RANDOM:
            config->frag_config.fragment_size = (rand() % 24) + 8;
            break;
        case FRAGMENTATION_OVERLAP:
            config->frag_config.fragment_size = size;
            config->frag_config.overlap_size = size / 2;
            break;
        default:
            config->frag_config.frag_type = FRAGMENTATION_NONE;
            break;
    }

    printf("[*] Fragmentation configured: type=%d, size=%d\n", type, size);
    return 0;
}

int setup_source_spoofing(evasion_config_t *config, const char *source_ip, int source_port) {
    if (source_ip) {
        strcpy(config->packet_config.source_ip, source_ip);
        config->packet_config.spoof_source_ip = 1;
    }

    if (source_port > 0) {
        config->packet_config.source_port = source_port;
        config->packet_config.randomize_source_port = 0;
    } else {
        config->packet_config.randomize_source_port = 1;
    }

    printf("[*] Source spoofing configured: IP=%s, Port=%d\n",
           source_ip ? source_ip : "auto", source_port);
    return 0;
}

int configure_proxy_chain(evasion_config_t *config, const char *proxy_list) {
    config->proxy_config.proxy_count = 0;

    if (proxy_list) {
        char *proxies = strdup(proxy_list);
        char *token = strtok(proxies, ",");

        while (token && config->proxy_config.proxy_count < MAX_PROXIES) {
            while (*token == ' ') token++;
            strcpy(config->proxy_config.proxy_chain[config->proxy_config.proxy_count], token);
            config->proxy_config.proxy_count++;
            token = strtok(NULL, ",");
        }

        free(proxies);
    }

    strcpy(config->proxy_config.proxy_type, "SOCKS5");
    config->proxy_config.proxy_timeout = 10000;

    printf("[*] Proxy chain configured with %d proxies\n", config->proxy_config.proxy_count);
    return 0;
}

int setup_http_evasion(evasion_config_t *config) {
    strcpy(config->http_config.http_headers,
           "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n"
           "Accept-Language: en-US,en;q=0.5\r\n"
           "Accept-Encoding: gzip, deflate\r\n"
           "DNT: 1\r\n"
           "Connection: keep-alive\r\n"
           "Upgrade-Insecure-Requests: 1\r\n");

    strcpy(config->http_config.ssl_ciphers,
           "ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:DHE+CHACHA20:!aNULL:!MD5:!DSS");

    config->http_config.use_random_user_agent = 1;
    config->http_config.http_tunneling = 0;

    printf("[*] HTTP evasion configured\n");
    return 0;
}

int perform_decoy_scan(const char *target, int port, evasion_config_t *config) {
    printf("[*] Performing decoy scan against %s:%d\n", target, port);

    int scan_order[MAX_DECOYS + 1];
    int total_scans = config->decoy_config.decoy_count + 1;

    for (int i = 0; i < total_scans; i++) {
        scan_order[i] = i;
    }

    if (config->decoy_config.randomize_order) {
        for (int i = total_scans - 1; i > 0; i--) {
            int j = rand() % (i + 1);
            int temp = scan_order[i];
            scan_order[i] = scan_order[j];
            scan_order[j] = temp;
        }
    }

    for (int i = 0; i < total_scans; i++) {
        const char *source_ip;

        if (scan_order[i] == config->decoy_config.real_ip_position) {
            source_ip = get_local_ip();
        } else {
            int decoy_index = scan_order[i];
            if (decoy_index > config->decoy_config.real_ip_position) {
                decoy_index--;
            }
            source_ip = config->decoy_config.decoy_ips[decoy_index];
        }

        printf("[*] Scanning from %s\n", source_ip);

        int result;
        switch (config->scan_methods[0]) {
            case SCAN_METHOD_TCP_SYN:
                result = tcp_syn_scan(target, port, config->timing_config.initial_rtt_timeout);
                break;
            case SCAN_METHOD_TCP_CONNECT:
                result = tcp_connect_scan(target, port, config->timing_config.initial_rtt_timeout);
                break;
            default:
                result = tcp_connect_scan(target, port, config->timing_config.initial_rtt_timeout);
        }

        global_evasion_stats.packets_sent++;

        if (config->timing_config.scan_delay > 0) {
            usleep(config->timing_config.scan_delay * 1000);
        }
    }

    log_evasion_attempt(config, "decoy_scan", 0);
    return 0;
}

int perform_fragmented_scan(const char *target, int port, evasion_config_t *config) {
    printf("[*] Performing fragmented scan against %s:%d\n", target, port);

    if (config->frag_config.frag_type == FRAGMENTATION_NONE) {
        return tcp_syn_scan(target, port, config->timing_config.initial_rtt_timeout);
    }

    int sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (sock < 0) {
        return tcp_connect_scan(target, port, config->timing_config.initial_rtt_timeout);
    }

    char packet[4096];
    char *local_ip = get_local_ip();
    int src_port = config->packet_config.randomize_source_port ?
                   (rand() % 65000) + 1000 : config->packet_config.source_port;

    craft_syn_packet(packet, local_ip, target, src_port, port);

    int fragment_size = config->frag_config.fragment_size;
    int total_len = sizeof(ip_header_t) + sizeof(tcp_header_t);
    int fragments = (total_len + fragment_size - 1) / fragment_size;

    printf("[*] Fragmenting packet into %d fragments of %d bytes\n", fragments, fragment_size);

    for (int i = 0; i < fragments; i++) {
        char fragment[4096];
        int frag_offset = i * fragment_size;
        int frag_len = (i == fragments - 1) ? (total_len - frag_offset) : fragment_size;

        memcpy(fragment, packet + frag_offset, frag_len);

        ip_header_t *ip_hdr = (ip_header_t *)fragment;
        ip_hdr->frag_off = htons((frag_offset / 8) | (i == fragments - 1 ? 0 : IP_MF));
        ip_hdr->tot_len = htons(sizeof(ip_header_t) + frag_len);
        ip_hdr->check = 0;
        ip_hdr->check = checksum(fragment, sizeof(ip_header_t));

        send_raw_packet(sock, fragment, sizeof(ip_header_t) + frag_len, target);
        global_evasion_stats.packets_sent++;

        if (config->frag_config.random_fragment_order && i < fragments - 1) {
            usleep((rand() % 100) * 1000);
        }
    }

    close(sock);
    log_evasion_attempt(config, "fragmented_scan", 0);
    return 0;
}

int perform_idle_scan(const char *target, int port, const char *zombie_host, evasion_config_t *config) {
    printf("[*] Performing idle scan against %s:%d using zombie %s\n", target, port, zombie_host);

    int initial_ipid = get_ip_id(zombie_host);
    if (initial_ipid < 0) {
        printf("[-] Failed to get initial IP ID from zombie host\n");
        return -1;
    }

    tcp_syn_scan(target, port, 1000);

    usleep(100000);

    int final_ipid = get_ip_id(zombie_host);
    if (final_ipid < 0) {
        printf("[-] Failed to get final IP ID from zombie host\n");
        return -1;
    }

    int ipid_increment = final_ipid - initial_ipid;

    if (ipid_increment == 2) {
        printf("[+] Port %d is open (IP ID increment: %d)\n", port, ipid_increment);
        log_evasion_attempt(config, "idle_scan_open", 1);
        return 0;
    } else if (ipid_increment == 1) {
        printf("[-] Port %d is closed (IP ID increment: %d)\n", port, ipid_increment);
        log_evasion_attempt(config, "idle_scan_closed", 1);
        return 1;
    } else {
        printf("[?] Port %d status unknown (IP ID increment: %d)\n", port, ipid_increment);
        log_evasion_attempt(config, "idle_scan_unknown", 0);
        return -1;
    }
}

int perform_bounce_scan(const char *target, int port, const char *ftp_relay, evasion_config_t *config) {
    printf("[*] Performing bounce scan against %s:%d via FTP relay %s\n", target, port, ftp_relay);

    int ftp_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (ftp_sock < 0) return -1;

    struct sockaddr_in ftp_addr;
    ftp_addr.sin_family = AF_INET;
    ftp_addr.sin_port = htons(21);
    ftp_addr.sin_addr.s_addr = inet_addr(ftp_relay);

    if (connect(ftp_sock, (struct sockaddr *)&ftp_addr, sizeof(ftp_addr)) < 0) {
        close(ftp_sock);
        return -1;
    }

    char buffer[1024];
    recv(ftp_sock, buffer, sizeof(buffer), 0);

    send(ftp_sock, "USER anonymous\r\n", 16, 0);
    recv(ftp_sock, buffer, sizeof(buffer), 0);

    send(ftp_sock, "PASS ftp@example.com\r\n", 22, 0);
    recv(ftp_sock, buffer, sizeof(buffer), 0);

    unsigned int target_ip = inet_addr(target);
    unsigned char *ip_bytes = (unsigned char *)&target_ip;

    char port_cmd[128];
    snprintf(port_cmd, sizeof(port_cmd), "PORT %d,%d,%d,%d,%d,%d\r\n",
             ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3],
             port >> 8, port & 0xFF);

    send(ftp_sock, port_cmd, strlen(port_cmd), 0);
    recv(ftp_sock, buffer, sizeof(buffer), 0);

    send(ftp_sock, "LIST\r\n", 6, 0);
    int bytes = recv(ftp_sock, buffer, sizeof(buffer), 0);

    close(ftp_sock);

    if (bytes > 0 && strstr(buffer, "425") == NULL) {
        printf("[+] Port %d appears to be open\n", port);
        log_evasion_attempt(config, "bounce_scan_open", 1);
        return 0;
    } else {
        printf("[-] Port %d appears to be closed/filtered\n", port);
        log_evasion_attempt(config, "bounce_scan_closed", 1);
        return 1;
    }
}

int perform_slow_scan(const char *target, int port, evasion_config_t *config) {
    printf("[*] Performing slow scan against %s:%d\n", target, port);

    int base_delay = config->timing_config.scan_delay;
    if (base_delay == 0) base_delay = 1000;

    int jitter = rand() % (base_delay / 2);
    int total_delay = base_delay + jitter;

    printf("[*] Using delay of %d ms\n", total_delay);

    usleep(total_delay * 1000);

    int result = tcp_syn_scan(target, port, config->timing_config.initial_rtt_timeout);

    global_evasion_stats.packets_sent++;
    log_evasion_attempt(config, "slow_scan", 0);

    return result;
}

int randomize_packet_timing(evasion_config_t *config) {
    int base_delay = config->timing_config.scan_delay;
    int max_jitter = config->timing_config.max_scan_delay;

    if (max_jitter == 0) max_jitter = base_delay;

    int jitter = rand() % max_jitter;
    int total_delay = base_delay + jitter;

    if (total_delay > 0) {
        usleep(total_delay * 1000);
    }

    return total_delay;
}

int randomize_scan_order(int *ports, int port_count) {
    for (int i = port_count - 1; i > 0; i--) {
        int j = rand() % (i + 1);
        int temp = ports[i];
        ports[i] = ports[j];
        ports[j] = temp;
    }

    return 0;
}

int detect_firewall_presence(const char *target, evasion_config_t *config) {
    printf("[*] Detecting firewall presence on %s\n", target);

    int open_responses = 0;
    int closed_responses = 0;
    int filtered_responses = 0;

    int test_ports[] = {80, 443, 22, 21, 25, 53, 110, 143, 993, 995};
    int port_count = sizeof(test_ports) / sizeof(test_ports[0]);

    for (int i = 0; i < port_count; i++) {
        struct timespec start, end;
        clock_gettime(CLOCK_MONOTONIC, &start);

        int result = tcp_syn_scan(target, test_ports[i], 2000);

        clock_gettime(CLOCK_MONOTONIC, &end);
        double response_time = (end.tv_sec - start.tv_sec) * 1000.0 +
                              (end.tv_nsec - start.tv_nsec) / 1000000.0;

        if (result == 0) {
            open_responses++;
        } else if (response_time < 10) {
            closed_responses++;
        } else {
            filtered_responses++;
        }

        usleep(100000);
    }

    printf("[*] Firewall detection results:\n");
    printf("    Open responses: %d\n", open_responses);
    printf("    Closed responses: %d\n", closed_responses);
    printf("    Filtered responses: %d\n", filtered_responses);

    if (filtered_responses > (port_count / 2)) {
        printf("[+] Firewall likely present (high filter rate)\n");
        strcat(global_evasion_stats.detected_security_systems, "Firewall ");
        return 1;
    } else if (closed_responses == port_count) {
        printf("[+] Possible stealth firewall (all ports appear closed)\n");
        strcat(global_evasion_stats.detected_security_systems, "Stealth-Firewall ");
        return 2;
    } else {
        printf("[-] No obvious firewall detected\n");
        return 0;
    }
}

int detect_ids_presence(const char *target, evasion_config_t *config) {
    printf("[*] Detecting IDS presence on %s\n", target);

    int baseline_time = 0;
    for (int i = 0; i < 3; i++) {
        struct timespec start, end;
        clock_gettime(CLOCK_MONOTONIC, &start);

        tcp_connect_scan(target, 80, 1000);

        clock_gettime(CLOCK_MONOTONIC, &end);
        baseline_time += (end.tv_sec - start.tv_sec) * 1000 +
                        (end.tv_nsec - start.tv_nsec) / 1000000;

        usleep(500000);
    }
    baseline_time /= 3;

    printf("[*] Baseline response time: %d ms\n", baseline_time);

    char suspicious_payload[1024];
    strcpy(suspicious_payload, "../../../../etc/passwd");

    struct timespec start, end;
    clock_gettime(CLOCK_MONOTONIC, &start);

    advanced_banner_grab(target, 80, suspicious_payload, sizeof(suspicious_payload),
                        "GET /../../../../etc/passwd HTTP/1.1\r\nHost: evil.com\r\n\r\n");

    clock_gettime(CLOCK_MONOTONIC, &end);
    int suspicious_time = (end.tv_sec - start.tv_sec) * 1000 +
                         (end.tv_nsec - start.tv_nsec) / 1000000;

    printf("[*] Suspicious request response time: %d ms\n", suspicious_time);

    if (suspicious_time > (baseline_time * 3)) {
        printf("[+] Possible IDS detected (delayed response to suspicious request)\n");
        strcat(global_evasion_stats.detected_security_systems, "IDS ");
        return 1;
    } else {
        printf("[-] No obvious IDS behavior detected\n");
        return 0;
    }
}

int detect_rate_limiting(const char *target, evasion_config_t *config) {
    printf("[*] Detecting rate limiting on %s\n", target);

    int successful_connections = 0;
    int failed_connections = 0;

    struct timespec start, end;
    clock_gettime(CLOCK_MONOTONIC, &start);

    for (int i = 0; i < 50; i++) {
        int result = tcp_connect_scan(target, 80, 500);

        if (result == 0) {
            successful_connections++;
        } else {
            failed_connections++;
        }

        if (i % 10 == 9) {
            clock_gettime(CLOCK_MONOTONIC, &end);
            double elapsed = (end.tv_sec - start.tv_sec) +
                           (end.tv_nsec - start.tv_nsec) / 1000000000.0;

            printf("[*] After %d requests in %.2fs: %d successful, %d failed\n",
                   i + 1, elapsed, successful_connections, failed_connections);
        }
    }

    clock_gettime(CLOCK_MONOTONIC, &end);
    double total_time = (end.tv_sec - start.tv_sec) +
                       (end.tv_nsec - start.tv_nsec) / 1000000000.0;

    double success_rate = (double)successful_connections / 50.0;
    double request_rate = 50.0 / total_time;

    printf("[*] Rate limiting analysis:\n");
    printf("    Success rate: %.2f%%\n", success_rate * 100);
    printf("    Request rate: %.2f req/sec\n", request_rate);

    if (success_rate < 0.7 && request_rate > 10) {
        printf("[+] Rate limiting likely detected\n");
        strcat(global_evasion_stats.detected_security_systems, "Rate-Limiter ");
        return 1;
    } else {
        printf("[-] No obvious rate limiting detected\n");
        return 0;
    }
}

int tcp_fin_scan(const char *target, int port, int timeout) {
    int sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (sock < 0) {
        return tcp_connect_scan(target, port, timeout);
    }

    char packet[4096];
    char *local_ip = get_local_ip();
    int src_port = (rand() % 65000) + 1000;

    craft_syn_packet(packet, local_ip, target, src_port, port);

    tcp_header_t *tcp_hdr = (tcp_header_t *)(packet + sizeof(ip_header_t));
    tcp_hdr->syn = 0;
    tcp_hdr->fin = 1;

    tcp_hdr->check = 0;
    tcp_hdr->check = checksum(tcp_hdr, sizeof(tcp_header_t));

    send_raw_packet(sock, packet, sizeof(ip_header_t) + sizeof(tcp_header_t), target);

    close(sock);
    usleep(timeout * 1000);

    return 0;
}

int tcp_null_scan(const char *target, int port, int timeout) {
    int sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (sock < 0) {
        return tcp_connect_scan(target, port, timeout);
    }

    char packet[4096];
    char *local_ip = get_local_ip();
    int src_port = (rand() % 65000) + 1000;

    craft_syn_packet(packet, local_ip, target, src_port, port);

    tcp_header_t *tcp_hdr = (tcp_header_t *)(packet + sizeof(ip_header_t));
    tcp_hdr->syn = 0;
    tcp_hdr->ack = 0;
    tcp_hdr->fin = 0;
    tcp_hdr->rst = 0;
    tcp_hdr->psh = 0;
    tcp_hdr->urg = 0;

    tcp_hdr->check = 0;
    tcp_hdr->check = checksum(tcp_hdr, sizeof(tcp_header_t));

    send_raw_packet(sock, packet, sizeof(ip_header_t) + sizeof(tcp_header_t), target);

    close(sock);
    usleep(timeout * 1000);

    return 0;
}

int tcp_xmas_scan(const char *target, int port, int timeout) {
    int sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (sock < 0) {
        return tcp_connect_scan(target, port, timeout);
    }

    char packet[4096];
    char *local_ip = get_local_ip();
    int src_port = (rand() % 65000) + 1000;

    craft_syn_packet(packet, local_ip, target, src_port, port);

    tcp_header_t *tcp_hdr = (tcp_header_t *)(packet + sizeof(ip_header_t));
    tcp_hdr->syn = 0;
    tcp_hdr->fin = 1;
    tcp_hdr->psh = 1;
    tcp_hdr->urg = 1;

    tcp_hdr->check = 0;
    tcp_hdr->check = checksum(tcp_hdr, sizeof(tcp_header_t));

    send_raw_packet(sock, packet, sizeof(ip_header_t) + sizeof(tcp_header_t), target);

    close(sock);
    usleep(timeout * 1000);

    return 0;
}

int tcp_ack_scan(const char *target, int port, int timeout) {
    int sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (sock < 0) {
        return tcp_connect_scan(target, port, timeout);
    }

    char packet[4096];
    char *local_ip = get_local_ip();
    int src_port = (rand() % 65000) + 1000;

    craft_syn_packet(packet, local_ip, target, src_port, port);

    tcp_header_t *tcp_hdr = (tcp_header_t *)(packet + sizeof(ip_header_t));
    tcp_hdr->syn = 0;
    tcp_hdr->ack = 1;

    tcp_hdr->check = 0;
    tcp_hdr->check = checksum(tcp_hdr, sizeof(tcp_header_t));

    send_raw_packet(sock, packet, sizeof(ip_header_t) + sizeof(tcp_header_t), target);

    close(sock);
    usleep(timeout * 1000);

    return 0;
}

void log_evasion_attempt(evasion_config_t *config, const char *technique, int success) {
    if (config->verbose_logging) {
        FILE *log = fopen(config->log_file, "a");
        if (log) {
            time_t now = time(NULL);
            fprintf(log, "[%s] %s: %s\n", ctime(&now), technique,
                   success ? "SUCCESS" : "ATTEMPT");
            fclose(log);
        }
    }

    global_evasion_stats.detection_attempts++;
    if (success) {
        global_evasion_stats.successful_evasions++;
        strcat(global_evasion_stats.evasion_techniques_used, technique);
        strcat(global_evasion_stats.evasion_techniques_used, " ");
    } else {
        global_evasion_stats.failed_evasions++;
    }
}

void print_evasion_report(evasion_stats_t *stats) {
    printf("\n=== Evasion Techniques Report ===\n");
    printf("Packets Sent: %d\n", stats->packets_sent);
    printf("Packets Received: %d\n", stats->packets_received);
    printf("Scan Duration: %d seconds\n", stats->scan_duration);
    printf("Detection Attempts: %d\n", stats->detection_attempts);
    printf("Successful Evasions: %d\n", stats->successful_evasions);
    printf("Failed Evasions: %d\n", stats->failed_evasions);

    if (strlen(stats->detected_security_systems) > 0) {
        printf("Detected Security Systems: %s\n", stats->detected_security_systems);
    }

    if (strlen(stats->evasion_techniques_used) > 0) {
        printf("Evasion Techniques Used: %s\n", stats->evasion_techniques_used);
    }

    double success_rate = (double)stats->successful_evasions / stats->detection_attempts * 100;
    printf("Evasion Success Rate: %.2f%%\n", success_rate);
}

int get_ip_id(const char *target) {
    int sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (sock < 0) return -1;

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
    } *icmp_hdr = (struct icmp*)packet;

    icmp_hdr->type = ICMP_ECHO;
    icmp_hdr->code = 0;
    icmp_hdr->id = htons(getpid());
    icmp_hdr->sequence = htons(1);
    icmp_hdr->checksum = 0;
    icmp_hdr->checksum = checksum(packet, sizeof(packet));

    sendto(sock, packet, sizeof(packet), 0, (struct sockaddr*)&addr, sizeof(addr));

    char response[1024];
    struct timeval timeout = {2, 0};
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    int bytes = recv(sock, response, sizeof(response), 0);
    close(sock);

    if (bytes > sizeof(ip_header_t)) {
        ip_header_t *ip_hdr = (ip_header_t *)response;
        return ntohs(ip_hdr->id);
    }

    return -1;
}