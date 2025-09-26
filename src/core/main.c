#include "../../include/core/scanner.h"
#include "../../include/network/network.h"

vulnerability_t vuln_database[MAX_CVE_DB_SIZE];
service_signature_t service_signatures[10000];
exploit_payload_t exploit_payloads[5000];
cloud_service_t cloud_services[1000];
int vuln_db_size = 0;
int sig_db_size = 0;
int payload_db_size = 0;
int cloud_db_size = 0;

static volatile int keep_running = 1;
static pthread_mutex_t report_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t print_mutex = PTHREAD_MUTEX_INITIALIZER;

void signal_handler(int sig) {
    (void)sig;
    keep_running = 0;
    printf("\n[!] Scan interrupted by user\n");
}

void print_banner(void) {
    printf("\n");
    printf("██╗   ██╗██╗   ██╗██╗     ███╗   ██╗███████╗ ██████╗ █████╗ ███╗   ██╗\n");
    printf("██║   ██║██║   ██║██║     ████╗  ██║██╔════╝██╔════╝██╔══██╗████╗  ████║\n");
    printf("██║   ██║██║   ██║██║     ██╔██╗ ██║███████╗██║     ███████║██╔██╗ ████║\n");
    printf("╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║╚════██║██║     ██╔══██║██║╚██╗╚██║\n");
    printf(" ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║███████║╚██████╗██║  ██║██║ ╚██╗██║\n");
    printf("  ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚═══╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝\n");
    printf("\n");
    printf("                    Advanced Cloud Vulnerability Scanner v2.1.337\n");
    printf("                    [ FOR AUTHORIZED TESTING ONLY ]\n");
    printf("                    Crafted by elite developers for elite pentesters\n\n");
}

void show_usage(const char *program_name) {
    printf("Usage: %s [OPTIONS]\n\n", program_name);
    printf("BASIC OPTIONS:\n");
    printf("  -t <target>      Target IP/hostname/range (CIDR supported)\n");
    printf("  -p <ports>       Port range (1-65535, 80,443,22 or 1-1000)\n");
    printf("  -T <threads>     Number of threads (1-%d)\n", MAX_THREADS);
    printf("  --timeout <ms>   Connection timeout in milliseconds\n");
    printf("  -o <file>        Output results to file\n\n");

    printf("SCAN TYPES:\n");
    printf("  -sT              TCP Connect scan (default)\n");
    printf("  -sS              SYN stealth scan (requires root)\n");
    printf("  -sU              UDP scan\n");
    printf("  -sN              Null scan\n");
    printf("  -sF              FIN scan\n");
    printf("  -sX              Xmas scan\n");
    printf("  -sA              ACK scan\n");
    printf("  --stealth        Maximum stealth mode\n\n");

    printf("ADVANCED OPTIONS:\n");
    printf("  --ssl            Perform SSL/TLS analysis\n");
    printf("  --web            Web application scanning\n");
    printf("  --cloud          Cloud service detection\n");
    printf("  --vuln           Vulnerability assessment\n");
    printf("  --aggressive     Aggressive scanning mode\n");
    printf("  --scripts        Run NSE-compatible scripts\n");
    printf("  --os-detect      Operating system detection\n");
    printf("  --version        Service version detection\n");
    printf("  --traceroute     Perform traceroute\n\n");

    printf("OUTPUT OPTIONS:\n");
    printf("  -v               Verbose output\n");
    printf("  -vv              Very verbose output\n");
    printf("  -vvv             Debug level output\n");
    printf("  --json           JSON output format\n");
    printf("  --xml            XML output format\n");
    printf("  --csv            CSV output format\n\n");

    printf("EXAMPLES:\n");
    printf("  %s -t 192.168.1.1 -p 1-1000 -T 100\n", program_name);
    printf("  %s -t target.com -sS -p 80,443,22 --ssl --web\n", program_name);
    printf("  %s -t 10.0.0.0/24 --cloud --vuln -o report.json\n", program_name);
    printf("  %s -t localhost --aggressive --scripts -vvv\n", program_name);
}

int parse_port_range(const char *port_str, int **ports, int *port_count) {
    *ports = malloc(MAX_PORTS * sizeof(int));
    *port_count = 0;

    if (strchr(port_str, ',')) {
        char *str_copy = strdup(port_str);
        char *token = strtok(str_copy, ",");

        while (token && *port_count < MAX_PORTS) {
            if (strchr(token, '-')) {
                int start, end;
                if (sscanf(token, "%d-%d", &start, &end) == 2) {
                    for (int i = start; i <= end && *port_count < MAX_PORTS; i++) {
                        if (i > 0 && i < 65536) {
                            (*ports)[(*port_count)++] = i;
                        }
                    }
                }
            } else {
                int port = atoi(token);
                if (port > 0 && port < 65536) {
                    (*ports)[(*port_count)++] = port;
                }
            }
            token = strtok(NULL, ",");
        }
        free(str_copy);
    } else if (strchr(port_str, '-')) {
        int start, end;
        if (sscanf(port_str, "%d-%d", &start, &end) == 2) {
            for (int i = start; i <= end && *port_count < MAX_PORTS; i++) {
                if (i > 0 && i < 65536) {
                    (*ports)[(*port_count)++] = i;
                }
            }
        }
    } else {
        int port = atoi(port_str);
        if (port > 0 && port < 65536) {
            (*ports)[(*port_count)++] = port;
        }
    }

    return *port_count > 0 ? 0 : -1;
}

void *scanner_thread(void *arg) {
    thread_data_t *data = (thread_data_t *)arg;
    struct timeval start, end;

    for (int i = 0; i < data->port_count && keep_running; i++) {
        int port = data->port_list[i];
        gettimeofday(&start, NULL);

        int result = -1;
        switch (data->scan_type) {
            case SCAN_TYPE_TCP:
                result = tcp_connect_scan(data->target_ip, port, data->timeout);
                break;
            case SCAN_TYPE_SYN:
                result = tcp_syn_scan(data->target_ip, port, data->timeout);
                break;
            case SCAN_TYPE_UDP:
                result = udp_scan(data->target_ip, port, data->timeout);
                break;
            case SCAN_TYPE_STEALTH:
                result = stealth_scan(data->target_ip, port, data->timeout);
                break;
            default:
                result = tcp_connect_scan(data->target_ip, port, data->timeout);
        }

        gettimeofday(&end, NULL);
        double response_time = (end.tv_sec - start.tv_sec) * 1000.0 + (end.tv_usec - start.tv_usec) / 1000.0;

        if (result == 0) {
            pthread_mutex_lock(data->report_mutex);

            port_result_t *port_result = &data->report->port_results[data->report->open_ports++];
            port_result->port = port;
            port_result->state = 1;
            port_result->response_time = response_time;

            char banner[MAX_BANNER_SIZE] = {0};
            if (banner_grab(data->target_ip, port, banner, sizeof(banner)) == 0) {
                strncpy(port_result->banner, banner, sizeof(port_result->banner) - 1);
            }

            pthread_mutex_unlock(data->report_mutex);

            pthread_mutex_lock(&print_mutex);
            printf("[+] %s:%d open (%.2fms)\n", data->target_ip, port, response_time);
            pthread_mutex_unlock(&print_mutex);
        }
    }

    return NULL;
}

int scan_target(const char *target, scan_config_t *config) {
    char target_ip[64];
    if (resolve_hostname(target, target_ip) != 0) {
        strcpy(target_ip, target);
    }

    int *ports;
    int port_count;
    char port_range[256];
    snprintf(port_range, sizeof(port_range), "%d-%d", config->port_start, config->port_end);

    if (parse_port_range(port_range, &ports, &port_count) != 0) {
        fprintf(stderr, "[-] Invalid port range\n");
        return -1;
    }

    scan_report_t report = {0};
    strcpy(report.target_ip, target_ip);
    report.port_results = malloc(MAX_PORTS * sizeof(port_result_t));
    report.vulnerabilities = malloc(MAX_CVE_DB_SIZE * sizeof(vulnerability_t));

    printf("[*] Starting scan against %s (%s)\n", target, target_ip);
    printf("[*] Scanning %d ports with %d threads\n", port_count, config->threads);

    struct timeval scan_start, scan_end;
    gettimeofday(&scan_start, NULL);

    pthread_t threads[MAX_THREADS];
    thread_data_t thread_data[MAX_THREADS];
    int ports_per_thread = port_count / config->threads;
    int remaining_ports = port_count % config->threads;

    for (int i = 0; i < config->threads; i++) {
        thread_data[i].thread_id = i;
        strcpy(thread_data[i].target_ip, target_ip);
        thread_data[i].port_list = ports + (i * ports_per_thread);
        thread_data[i].port_count = ports_per_thread + (i < remaining_ports ? 1 : 0);
        thread_data[i].timeout = config->timeout;
        thread_data[i].scan_type = config->scan_type;
        thread_data[i].report = &report;
        thread_data[i].report_mutex = &report_mutex;

        if (pthread_create(&threads[i], NULL, scanner_thread, &thread_data[i]) != 0) {
            perror("pthread_create");
            return -1;
        }
    }

    for (int i = 0; i < config->threads; i++) {
        pthread_join(threads[i], NULL);
    }

    gettimeofday(&scan_end, NULL);
    report.scan_time = (scan_end.tv_sec - scan_start.tv_sec) + (scan_end.tv_usec - scan_start.tv_usec) / 1000000.0;
    report.total_ports_scanned = port_count;

    printf("\n[*] Scan completed in %.2f seconds\n", report.scan_time);
    printf("[*] %d ports scanned, %d open\n", report.total_ports_scanned, report.open_ports);

    free(ports);
    free(report.port_results);
    free(report.vulnerabilities);

    return 0;
}

int main(int argc, char *argv[]) {
    if (geteuid() != 0) {
        printf("[!] Warning: Running without root privileges. Some scan types will be unavailable.\n\n");
    }

    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    if (argc < 2) {
        print_banner();
        show_usage(argv[0]);
        return 1;
    }

    scan_config_t config = {
        .port_start = 1,
        .port_end = 1000,
        .scan_type = SCAN_TYPE_TCP,
        .timeout = 1000,
        .threads = 100,
        .verbose = 0,
        .stealth = 0,
        .aggressive = 0,
        .enable_ssl_scan = 0,
        .enable_web_scan = 0,
        .enable_cloud_scan = 0,
        .enable_vuln_scan = 0
    };

    char *target = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-t") == 0 && i + 1 < argc) {
            target = argv[++i];
        } else if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) {
            if (strchr(argv[i + 1], '-')) {
                sscanf(argv[++i], "%d-%d", &config.port_start, &config.port_end);
            } else {
                config.port_start = config.port_end = atoi(argv[++i]);
            }
        } else if (strcmp(argv[i], "-T") == 0 && i + 1 < argc) {
            config.threads = atoi(argv[++i]);
            if (config.threads > MAX_THREADS) config.threads = MAX_THREADS;
        } else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
            config.timeout = atoi(argv[++i]);
        } else if (strcmp(argv[i], "-sS") == 0) {
            config.scan_type = SCAN_TYPE_SYN;
        } else if (strcmp(argv[i], "-sU") == 0) {
            config.scan_type = SCAN_TYPE_UDP;
        } else if (strcmp(argv[i], "--stealth") == 0) {
            config.stealth = 1;
            config.scan_type = SCAN_TYPE_STEALTH;
        } else if (strcmp(argv[i], "--ssl") == 0) {
            config.enable_ssl_scan = 1;
        } else if (strcmp(argv[i], "--web") == 0) {
            config.enable_web_scan = 1;
        } else if (strcmp(argv[i], "--cloud") == 0) {
            config.enable_cloud_scan = 1;
        } else if (strcmp(argv[i], "--vuln") == 0) {
            config.enable_vuln_scan = 1;
        } else if (strcmp(argv[i], "--aggressive") == 0) {
            config.aggressive = 1;
        } else if (strcmp(argv[i], "-v") == 0) {
            config.verbose = 1;
        } else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            strcpy(config.output_file, argv[++i]);
        }
    }

    if (!target) {
        fprintf(stderr, "[-] No target specified\n");
        return 1;
    }

    print_banner();

    if (init_scanner() != 0) {
        fprintf(stderr, "[-] Failed to initialize scanner\n");
        return 1;
    }

    int result = scan_target(target, &config);

    cleanup_scanner();

    return result;
}