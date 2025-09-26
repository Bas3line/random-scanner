#include "../../include/core/scanner.h"
#include "../../include/network/network.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>

#define MAX_NETWORK_HOSTS 65536
#define MAX_ROUTES 1024
#define MAX_INTERFACES 64
#define MAX_ARP_ENTRIES 4096
#define MAX_TOPOLOGY_NODES 512

typedef struct {
    char ip_address[16];
    char mac_address[18];
    char hostname[256];
    int is_alive;
    int open_ports[1000];
    int port_count;
    char os_fingerprint[128];
    char vendor[64];
    double response_time;
    int hop_count;
    char services[2048];
    time_t last_seen;
} network_host_t;

typedef struct {
    char interface[16];
    char ip_address[16];
    char netmask[16];
    char broadcast[16];
    char mac_address[18];
    int is_up;
    int mtu;
    long rx_packets;
    long tx_packets;
    long rx_bytes;
    long tx_bytes;
} network_interface_t;

typedef struct {
    char destination[16];
    char gateway[16];
    char netmask[16];
    char interface[16];
    int metric;
    int is_default;
} route_entry_t;

typedef struct {
    char ip_address[16];
    char mac_address[18];
    char interface[16];
    int is_static;
    time_t timestamp;
} arp_entry_t;

typedef struct {
    char node_id[64];
    char ip_address[16];
    char mac_address[18];
    int node_type;
    char connections[32][16];
    int connection_count;
    double coordinates[2];
    char vendor[64];
    char device_type[32];
} topology_node_t;

typedef struct {
    int total_hosts;
    int alive_hosts;
    network_host_t hosts[MAX_NETWORK_HOSTS];

    int interface_count;
    network_interface_t interfaces[MAX_INTERFACES];

    int route_count;
    route_entry_t routes[MAX_ROUTES];

    int arp_count;
    arp_entry_t arp_table[MAX_ARP_ENTRIES];

    int topology_nodes;
    topology_node_t topology[MAX_TOPOLOGY_NODES];

    char network_ranges[16][20];
    int range_count;

    char gateway_ip[16];
    char dns_servers[8][16];
    int dns_count;

    char dhcp_server[16];
    char domain_name[128];

    time_t scan_start;
    time_t scan_end;
} network_map_t;

int perform_network_discovery(const char *target_range, network_map_t *map);
int discover_local_interfaces(network_map_t *map);
int scan_network_range(const char *range, network_map_t *map);
int ping_sweep(const char *network, int prefix, network_map_t *map);
int arp_scan(const char *network, network_map_t *map);
int tcp_syn_discovery(const char *network, network_map_t *map);
int udp_discovery(const char *network, network_map_t *map);
int icmp_discovery(const char *network, network_map_t *map);

int enumerate_network_services(network_host_t *host);
int perform_os_detection_scan(network_host_t *host);
int reverse_dns_lookup(network_host_t *host);
int mac_vendor_lookup(const char *mac, char *vendor);

int discover_network_topology(network_map_t *map);
int trace_network_paths(network_map_t *map);
int identify_network_devices(network_map_t *map);
int detect_vlans(network_map_t *map);
int scan_wireless_networks(network_map_t *map);

int analyze_routing_table(network_map_t *map);
int discover_dhcp_servers(network_map_t *map);
int enumerate_dns_servers(network_map_t *map);
int detect_network_segments(network_map_t *map);

int perform_port_knocking(const char *target, int *ports, int port_count);
int stealth_network_scan(const char *target, network_map_t *map);
int fragmented_scan(const char *target, network_map_t *map);
int timing_attack_detection(const char *target);

void generate_network_graph(network_map_t *map, const char *output_file);
void print_network_summary(network_map_t *map);
void export_network_data(network_map_t *map, const char *format, const char *file);

static const char *common_ports[] = {
    "21", "22", "23", "25", "53", "80", "110", "111", "135", "139",
    "143", "443", "993", "995", "1433", "1521", "3306", "3389", "5432", "6379"
};

static const char *mac_vendors[] = {
    "00:50:56:VMware", "08:00:27:VirtualBox", "00:1B:63:Apple",
    "00:24:C4:Dell", "00:1C:14:Cisco", "70:B3:17:Apple"
};

int perform_network_discovery(const char *target_range, network_map_t *map) {
    memset(map, 0, sizeof(network_map_t));
    map->scan_start = time(NULL);

    printf("[*] Starting comprehensive network discovery for %s\n", target_range);

    discover_local_interfaces(map);
    scan_network_range(target_range, map);

    char network_base[16];
    int prefix;
    if (sscanf(target_range, "%15[^/]/%d", network_base, &prefix) == 2) {
        ping_sweep(network_base, prefix, map);
        arp_scan(network_base, map);
        tcp_syn_discovery(network_base, map);
        udp_discovery(network_base, map);
        icmp_discovery(network_base, map);
    }

    for (int i = 0; i < map->alive_hosts; i++) {
        enumerate_network_services(&map->hosts[i]);
        perform_os_detection_scan(&map->hosts[i]);
        reverse_dns_lookup(&map->hosts[i]);
    }

    discover_network_topology(map);
    trace_network_paths(map);
    identify_network_devices(map);
    analyze_routing_table(map);
    discover_dhcp_servers(map);
    enumerate_dns_servers(map);

    map->scan_end = time(NULL);
    printf("[*] Network discovery completed in %ld seconds\n", map->scan_end - map->scan_start);

    return 0;
}

int discover_local_interfaces(network_map_t *map) {
    struct ifaddrs *ifaddr, *ifa;
    map->interface_count = 0;

    if (getifaddrs(&ifaddr) == -1) {
        return -1;
    }

    for (ifa = ifaddr; ifa != NULL && map->interface_count < MAX_INTERFACES; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == NULL) continue;

        if (ifa->ifa_addr->sa_family == AF_INET) {
            network_interface_t *iface = &map->interfaces[map->interface_count];

            strncpy(iface->interface, ifa->ifa_name, sizeof(iface->interface) - 1);

            struct sockaddr_in *addr = (struct sockaddr_in *)ifa->ifa_addr;
            strcpy(iface->ip_address, inet_ntoa(addr->sin_addr));

            if (ifa->ifa_netmask) {
                struct sockaddr_in *netmask = (struct sockaddr_in *)ifa->ifa_netmask;
                strcpy(iface->netmask, inet_ntoa(netmask->sin_addr));
            }

            if (ifa->ifa_broadaddr) {
                struct sockaddr_in *broadcast = (struct sockaddr_in *)ifa->ifa_broadaddr;
                strcpy(iface->broadcast, inet_ntoa(broadcast->sin_addr));
            }

            iface->is_up = (ifa->ifa_flags & IFF_UP) ? 1 : 0;

            int sock = socket(AF_INET, SOCK_DGRAM, 0);
            if (sock >= 0) {
                struct ifreq ifr;
                strcpy(ifr.ifr_name, ifa->ifa_name);

                if (ioctl(sock, SIOCGIFMTU, &ifr) == 0) {
                    iface->mtu = ifr.ifr_mtu;
                }

                if (ioctl(sock, SIOCGIFHWADDR, &ifr) == 0) {
                    snprintf(iface->mac_address, sizeof(iface->mac_address),
                            "%02x:%02x:%02x:%02x:%02x:%02x",
                            (unsigned char)ifr.ifr_hwaddr.sa_data[0],
                            (unsigned char)ifr.ifr_hwaddr.sa_data[1],
                            (unsigned char)ifr.ifr_hwaddr.sa_data[2],
                            (unsigned char)ifr.ifr_hwaddr.sa_data[3],
                            (unsigned char)ifr.ifr_hwaddr.sa_data[4],
                            (unsigned char)ifr.ifr_hwaddr.sa_data[5]);
                }
                close(sock);
            }

            char stats_path[256];
            snprintf(stats_path, sizeof(stats_path), "/sys/class/net/%s/statistics/rx_packets", ifa->ifa_name);
            FILE *rx_file = fopen(stats_path, "r");
            if (rx_file) {
                fscanf(rx_file, "%ld", &iface->rx_packets);
                fclose(rx_file);
            }

            snprintf(stats_path, sizeof(stats_path), "/sys/class/net/%s/statistics/tx_packets", ifa->ifa_name);
            FILE *tx_file = fopen(stats_path, "r");
            if (tx_file) {
                fscanf(tx_file, "%ld", &iface->tx_packets);
                fclose(tx_file);
            }

            map->interface_count++;
        }
    }

    freeifaddrs(ifaddr);
    return map->interface_count;
}

int scan_network_range(const char *range, network_map_t *map) {
    char network[16];
    int prefix;

    if (sscanf(range, "%15[^/]/%d", network, &prefix) != 2) {
        return -1;
    }

    strcpy(map->network_ranges[map->range_count], range);
    map->range_count++;

    unsigned int net_addr = inet_addr(network);
    unsigned int mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF;
    unsigned int host_count = (~mask) & 0xFFFFFFFF;

    printf("[*] Scanning %s (%u hosts)\n", range, host_count);

    for (unsigned int i = 1; i < host_count && map->total_hosts < MAX_NETWORK_HOSTS; i++) {
        unsigned int host_addr = ntohl(net_addr) + i;
        struct in_addr addr;
        addr.s_addr = htonl(host_addr);

        network_host_t *host = &map->hosts[map->total_hosts];
        strcpy(host->ip_address, inet_ntoa(addr));
        host->is_alive = 0;
        host->port_count = 0;
        host->last_seen = time(NULL);
        host->hop_count = -1;

        map->total_hosts++;
    }

    return 0;
}

int ping_sweep(const char *network, int prefix, network_map_t *map) {
    printf("[*] Performing ICMP ping sweep\n");

    for (int i = 0; i < map->total_hosts; i++) {
        struct timespec start, end;
        clock_gettime(CLOCK_MONOTONIC, &start);

        int sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
        if (sock < 0) {
            continue;
        }

        struct sockaddr_in addr;
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = inet_addr(map->hosts[i].ip_address);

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
        icmp_hdr->sequence = htons(i);
        icmp_hdr->checksum = 0;
        icmp_hdr->checksum = checksum(packet, sizeof(packet));

        sendto(sock, packet, sizeof(packet), 0, (struct sockaddr*)&addr, sizeof(addr));

        char response[1024];
        struct sockaddr_in from;
        socklen_t from_len = sizeof(from);

        struct timeval timeout = {1, 0};
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

        int bytes = recvfrom(sock, response, sizeof(response), 0,
                           (struct sockaddr*)&from, &from_len);

        clock_gettime(CLOCK_MONOTONIC, &end);

        if (bytes > 0) {
            map->hosts[i].is_alive = 1;
            map->alive_hosts++;
            map->hosts[i].response_time = (end.tv_sec - start.tv_sec) * 1000.0 +
                                        (end.tv_nsec - start.tv_nsec) / 1000000.0;
        }

        close(sock);
    }

    return map->alive_hosts;
}

int arp_scan(const char *network, network_map_t *map) {
    printf("[*] Performing ARP scan\n");

    FILE *arp_table = fopen("/proc/net/arp", "r");
    if (!arp_table) {
        return -1;
    }

    char line[256];
    map->arp_count = 0;

    while (fgets(line, sizeof(line), arp_table) && map->arp_count < MAX_ARP_ENTRIES) {
        if (line[0] == 'I') continue;

        arp_entry_t *entry = &map->arp_table[map->arp_count];

        char flags[16], device[16];
        if (sscanf(line, "%15s %*s %15s %17s %*s %15s",
                   entry->ip_address, flags, entry->mac_address, device) == 4) {

            strcpy(entry->interface, device);
            entry->is_static = (strstr(flags, "PERM") != NULL);
            entry->timestamp = time(NULL);

            for (int i = 0; i < map->total_hosts; i++) {
                if (strcmp(map->hosts[i].ip_address, entry->ip_address) == 0) {
                    strcpy(map->hosts[i].mac_address, entry->mac_address);
                    if (!map->hosts[i].is_alive) {
                        map->hosts[i].is_alive = 1;
                        map->alive_hosts++;
                    }
                    mac_vendor_lookup(entry->mac_address, map->hosts[i].vendor);
                    break;
                }
            }

            map->arp_count++;
        }
    }

    fclose(arp_table);
    return map->arp_count;
}

int tcp_syn_discovery(const char *network, network_map_t *map) {
    printf("[*] Performing TCP SYN discovery\n");

    int common_port_count = sizeof(common_ports) / sizeof(common_ports[0]);

    for (int i = 0; i < map->total_hosts; i++) {
        if (!map->hosts[i].is_alive) {
            for (int p = 0; p < common_port_count; p++) {
                int port = atoi(common_ports[p]);
                int result = tcp_connect_scan(map->hosts[i].ip_address, port, 1000);

                if (result == 0) {
                    if (!map->hosts[i].is_alive) {
                        map->hosts[i].is_alive = 1;
                        map->alive_hosts++;
                    }
                    map->hosts[i].open_ports[map->hosts[i].port_count++] = port;
                }
            }
        }
    }

    return 0;
}

int udp_discovery(const char *network, network_map_t *map) {
    printf("[*] Performing UDP discovery\n");

    int udp_ports[] = {53, 67, 68, 123, 161, 500, 514, 1194};
    int udp_port_count = sizeof(udp_ports) / sizeof(udp_ports[0]);

    for (int i = 0; i < map->total_hosts; i++) {
        for (int p = 0; p < udp_port_count; p++) {
            int result = udp_scan(map->hosts[i].ip_address, udp_ports[p], 2000);

            if (result == 0) {
                if (!map->hosts[i].is_alive) {
                    map->hosts[i].is_alive = 1;
                    map->alive_hosts++;
                }
                map->hosts[i].open_ports[map->hosts[i].port_count++] = udp_ports[p];
            }
        }
    }

    return 0;
}

int icmp_discovery(const char *network, network_map_t *map) {
    printf("[*] Performing ICMP timestamp discovery\n");

    for (int i = 0; i < map->total_hosts; i++) {
        if (map->hosts[i].is_alive) continue;

        int sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
        if (sock < 0) continue;

        struct sockaddr_in addr;
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = inet_addr(map->hosts[i].ip_address);

        char packet[64];
        memset(packet, 0, sizeof(packet));

        struct icmp_timestamp {
            unsigned char type;
            unsigned char code;
            unsigned short checksum;
            unsigned short id;
            unsigned short sequence;
            unsigned int originate;
            unsigned int receive;
            unsigned int transmit;
        } *ts_hdr = (struct icmp_timestamp*)packet;

        ts_hdr->type = ICMP_TIMESTAMP;
        ts_hdr->code = 0;
        ts_hdr->id = htons(getpid());
        ts_hdr->sequence = htons(i);
        ts_hdr->originate = htonl(time(NULL) * 1000);

        sendto(sock, packet, sizeof(packet), 0, (struct sockaddr*)&addr, sizeof(addr));

        char response[1024];
        struct timeval timeout = {2, 0};
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

        if (recv(sock, response, sizeof(response), 0) > 0) {
            map->hosts[i].is_alive = 1;
            map->alive_hosts++;
        }

        close(sock);
    }

    return 0;
}

int enumerate_network_services(network_host_t *host) {
    strcpy(host->services, "");

    for (int i = 0; i < host->port_count; i++) {
        char banner[512];
        if (banner_grab(host->ip_address, host->open_ports[i], banner, sizeof(banner)) == 0) {
            char service_info[600];

            if (host->open_ports[i] == 22 && strstr(banner, "SSH")) {
                snprintf(service_info, sizeof(service_info), "SSH:%s;", banner);
            } else if (host->open_ports[i] == 80 && strstr(banner, "HTTP")) {
                snprintf(service_info, sizeof(service_info), "HTTP:%s;", banner);
            } else if (host->open_ports[i] == 21 && strstr(banner, "FTP")) {
                snprintf(service_info, sizeof(service_info), "FTP:%s;", banner);
            } else {
                snprintf(service_info, sizeof(service_info), "%d:%s;", host->open_ports[i], banner);
            }

            if (strlen(host->services) + strlen(service_info) < sizeof(host->services) - 1) {
                strcat(host->services, service_info);
            }
        }
    }

    return 0;
}

int perform_os_detection_scan(network_host_t *host) {
    strcpy(host->os_fingerprint, "Unknown");

    if (host->port_count == 0) return -1;

    struct timespec start, end;
    clock_gettime(CLOCK_MONOTONIC, &start);

    int result = tcp_connect_scan(host->ip_address, 80, 1000);

    clock_gettime(CLOCK_MONOTONIC, &end);

    double response_time = (end.tv_sec - start.tv_sec) * 1000.0 +
                          (end.tv_nsec - start.tv_nsec) / 1000000.0;

    if (response_time < 10) {
        strcpy(host->os_fingerprint, "Linux (fast response)");
    } else if (response_time > 100) {
        strcpy(host->os_fingerprint, "Windows (slow response)");
    } else {
        strcpy(host->os_fingerprint, "Unix-like (medium response)");
    }

    if (strstr(host->services, "Microsoft")) {
        strcpy(host->os_fingerprint, "Windows Server");
    } else if (strstr(host->services, "Apache") || strstr(host->services, "nginx")) {
        strcpy(host->os_fingerprint, "Linux/Unix");
    } else if (strstr(host->services, "OpenSSH")) {
        strcpy(host->os_fingerprint, "Linux/BSD");
    }

    return 0;
}

int reverse_dns_lookup(network_host_t *host) {
    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr(host->ip_address);

    char hostname[256];
    int result = getnameinfo((struct sockaddr*)&addr, sizeof(addr),
                           hostname, sizeof(hostname), NULL, 0, 0);

    if (result == 0) {
        strcpy(host->hostname, hostname);
    } else {
        strcpy(host->hostname, "");
    }

    return result;
}

int mac_vendor_lookup(const char *mac, char *vendor) {
    strcpy(vendor, "Unknown");

    int vendor_count = sizeof(mac_vendors) / sizeof(mac_vendors[0]);

    for (int i = 0; i < vendor_count; i++) {
        char mac_prefix[9];
        strncpy(mac_prefix, mac_vendors[i], 8);
        mac_prefix[8] = '\0';

        if (strncasecmp(mac, mac_prefix, 8) == 0) {
            strcpy(vendor, strchr(mac_vendors[i], ':') + 1);
            return 0;
        }
    }

    return -1;
}

int discover_network_topology(network_map_t *map) {
    printf("[*] Discovering network topology\n");

    map->topology_nodes = 0;

    for (int i = 0; i < map->alive_hosts; i++) {
        if (map->topology_nodes >= MAX_TOPOLOGY_NODES) break;

        topology_node_t *node = &map->topology[map->topology_nodes];

        snprintf(node->node_id, sizeof(node->node_id), "host_%d", i);
        strcpy(node->ip_address, map->hosts[i].ip_address);
        strcpy(node->mac_address, map->hosts[i].mac_address);
        strcpy(node->vendor, map->hosts[i].vendor);

        if (strstr(map->hosts[i].services, "router") || strstr(map->hosts[i].services, "gateway")) {
            node->node_type = 1;
            strcpy(node->device_type, "Router");
        } else if (strstr(map->hosts[i].services, "switch")) {
            node->node_type = 2;
            strcpy(node->device_type, "Switch");
        } else if (strstr(map->hosts[i].services, "printer")) {
            node->node_type = 3;
            strcpy(node->device_type, "Printer");
        } else {
            node->node_type = 0;
            strcpy(node->device_type, "Host");
        }

        node->connection_count = 0;
        node->coordinates[0] = (double)i * 50.0;
        node->coordinates[1] = (double)(i % 10) * 50.0;

        map->topology_nodes++;
    }

    return map->topology_nodes;
}

int trace_network_paths(network_map_t *map) {
    printf("[*] Tracing network paths\n");

    for (int i = 0; i < map->alive_hosts; i++) {
        int hop_count = traceroute(map->hosts[i].ip_address, 15);
        map->hosts[i].hop_count = hop_count;
    }

    return 0;
}

int identify_network_devices(network_map_t *map) {
    printf("[*] Identifying network devices\n");

    for (int i = 0; i < map->alive_hosts; i++) {
        network_host_t *host = &map->hosts[i];

        if (host->port_count > 10) {
            if (strstr(host->services, "HTTP") && strstr(host->services, "SNMP")) {
                strcpy(host->vendor, "Network Device");
            }
        }

        if (strstr(host->services, "161") || strstr(host->services, "SNMP")) {
            strcpy(host->vendor, "Managed Device");
        }

        for (int p = 0; p < host->port_count; p++) {
            if (host->open_ports[p] == 631) {
                strcpy(host->vendor, "Printer");
                break;
            } else if (host->open_ports[p] == 5060) {
                strcpy(host->vendor, "VoIP Device");
                break;
            } else if (host->open_ports[p] == 1900) {
                strcpy(host->vendor, "UPnP Device");
                break;
            }
        }
    }

    return 0;
}

int detect_vlans(network_map_t *map) {
    printf("[*] Detecting VLANs\n");

    for (int i = 0; i < map->interface_count; i++) {
        network_interface_t *iface = &map->interfaces[i];

        if (strchr(iface->interface, '.')) {
            printf("[*] VLAN interface detected: %s\n", iface->interface);
        }
    }

    FILE *vlan_proc = fopen("/proc/net/vlan/config", "r");
    if (vlan_proc) {
        char line[256];
        while (fgets(line, sizeof(line), vlan_proc)) {
            if (strstr(line, "eth") || strstr(line, "ens")) {
                printf("[*] VLAN configuration: %s", line);
            }
        }
        fclose(vlan_proc);
    }

    return 0;
}

int scan_wireless_networks(network_map_t *map) {
    printf("[*] Scanning for wireless networks\n");

    FILE *iwlist = popen("iwlist scan 2>/dev/null", "r");
    if (!iwlist) {
        return -1;
    }

    char line[512];
    while (fgets(line, sizeof(line), iwlist)) {
        if (strstr(line, "ESSID:")) {
            printf("[*] Wireless network: %s", line);
        }
        if (strstr(line, "Address:")) {
            printf("[*] Access point: %s", line);
        }
    }

    pclose(iwlist);
    return 0;
}

int analyze_routing_table(network_map_t *map) {
    FILE *route_file = fopen("/proc/net/route", "r");
    if (!route_file) {
        return -1;
    }

    char line[256];
    map->route_count = 0;

    while (fgets(line, sizeof(line), route_file) && map->route_count < MAX_ROUTES) {
        if (line[0] == 'I') continue;

        route_entry_t *route = &map->routes[map->route_count];

        char interface[16];
        unsigned long dest, gateway, mask;
        int flags, metric;

        if (sscanf(line, "%15s %lx %lx %x %*d %*d %d %lx",
                   interface, &dest, &gateway, &flags, &metric, &mask) == 6) {

            strcpy(route->interface, interface);

            struct in_addr addr;
            addr.s_addr = dest;
            strcpy(route->destination, inet_ntoa(addr));

            addr.s_addr = gateway;
            strcpy(route->gateway, inet_ntoa(addr));

            addr.s_addr = mask;
            strcpy(route->netmask, inet_ntoa(addr));

            route->metric = metric;
            route->is_default = (dest == 0);

            if (route->is_default) {
                strcpy(map->gateway_ip, route->gateway);
            }

            map->route_count++;
        }
    }

    fclose(route_file);
    return map->route_count;
}

int discover_dhcp_servers(network_map_t *map) {
    strcpy(map->dhcp_server, "");

    for (int i = 0; i < map->alive_hosts; i++) {
        for (int p = 0; p < map->hosts[i].port_count; p++) {
            if (map->hosts[i].open_ports[p] == 67) {
                strcpy(map->dhcp_server, map->hosts[i].ip_address);
                printf("[*] DHCP server detected: %s\n", map->dhcp_server);
                return 0;
            }
        }
    }

    return -1;
}

int enumerate_dns_servers(network_map_t *map) {
    map->dns_count = 0;

    FILE *resolv_conf = fopen("/etc/resolv.conf", "r");
    if (!resolv_conf) {
        return -1;
    }

    char line[256];
    while (fgets(line, sizeof(line), resolv_conf) && map->dns_count < 8) {
        if (strncmp(line, "nameserver", 10) == 0) {
            char dns_ip[16];
            if (sscanf(line, "nameserver %15s", dns_ip) == 1) {
                strcpy(map->dns_servers[map->dns_count], dns_ip);
                map->dns_count++;
            }
        }
        if (strncmp(line, "domain", 6) == 0) {
            sscanf(line, "domain %127s", map->domain_name);
        }
    }

    fclose(resolv_conf);
    return map->dns_count;
}

int detect_network_segments(network_map_t *map) {
    printf("[*] Analyzing network segments\n");

    for (int i = 0; i < map->alive_hosts; i++) {
        network_host_t *host = &map->hosts[i];

        unsigned int ip_addr = inet_addr(host->ip_address);
        unsigned char *ip_bytes = (unsigned char*)&ip_addr;

        printf("[*] Host %s in subnet %d.%d.%d.0/24\n",
               host->ip_address, ip_bytes[0], ip_bytes[1], ip_bytes[2]);

        if (ip_bytes[0] == 192 && ip_bytes[1] == 168) {
            printf("[*]   Private network (RFC 1918)\n");
        } else if (ip_bytes[0] == 10) {
            printf("[*]   Private network (RFC 1918)\n");
        } else if (ip_bytes[0] == 172 && ip_bytes[1] >= 16 && ip_bytes[1] <= 31) {
            printf("[*]   Private network (RFC 1918)\n");
        } else {
            printf("[*]   Public network\n");
        }
    }

    return 0;
}

int perform_port_knocking(const char *target, int *ports, int port_count) {
    printf("[*] Performing port knocking sequence on %s\n", target);

    for (int i = 0; i < port_count; i++) {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) continue;

        struct sockaddr_in addr;
        addr.sin_family = AF_INET;
        addr.sin_port = htons(ports[i]);
        addr.sin_addr.s_addr = inet_addr(target);

        connect(sock, (struct sockaddr*)&addr, sizeof(addr));
        close(sock);

        usleep(100000);
    }

    return 0;
}

int stealth_network_scan(const char *target, network_map_t *map) {
    printf("[*] Performing stealth scan on %s\n", target);

    usleep(rand() % 1000000);

    int result = tcp_syn_scan(target, 80, 2000);

    usleep(rand() % 500000);

    return result;
}

int fragmented_scan(const char *target, network_map_t *map) {
    printf("[*] Performing fragmented scan on %s\n", target);

    int sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (sock < 0) {
        return tcp_connect_scan(target, 80, 1000);
    }

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr(target);

    char packet1[40], packet2[40];
    memset(packet1, 0, sizeof(packet1));
    memset(packet2, 0, sizeof(packet2));

    sendto(sock, packet1, sizeof(packet1), 0, (struct sockaddr*)&addr, sizeof(addr));
    usleep(10000);
    sendto(sock, packet2, sizeof(packet2), 0, (struct sockaddr*)&addr, sizeof(addr));

    close(sock);
    return 0;
}

int timing_attack_detection(const char *target) {
    struct timespec times[10];
    double response_times[10];

    for (int i = 0; i < 10; i++) {
        clock_gettime(CLOCK_MONOTONIC, &times[i]);
        tcp_connect_scan(target, 22, 1000);

        struct timespec end;
        clock_gettime(CLOCK_MONOTONIC, &end);

        response_times[i] = (end.tv_sec - times[i].tv_sec) * 1000.0 +
                           (end.tv_nsec - times[i].tv_nsec) / 1000000.0;
    }

    double avg_time = 0;
    for (int i = 0; i < 10; i++) {
        avg_time += response_times[i];
    }
    avg_time /= 10;

    printf("[*] Average response time: %.2f ms\n", avg_time);

    double variance = 0;
    for (int i = 0; i < 10; i++) {
        variance += (response_times[i] - avg_time) * (response_times[i] - avg_time);
    }
    variance /= 10;

    if (variance > 100) {
        printf("[*] High timing variance detected - possible rate limiting\n");
        return 1;
    }

    return 0;
}

void generate_network_graph(network_map_t *map, const char *output_file) {
    FILE *graph = fopen(output_file, "w");
    if (!graph) return;

    fprintf(graph, "digraph NetworkTopology {\n");
    fprintf(graph, "  rankdir=TB;\n");
    fprintf(graph, "  node [shape=box];\n\n");

    for (int i = 0; i < map->topology_nodes; i++) {
        topology_node_t *node = &map->topology[i];
        fprintf(graph, "  \"%s\" [label=\"%s\\n%s\\n%s\"];\n",
                node->node_id, node->ip_address, node->device_type, node->vendor);
    }

    fprintf(graph, "\n");

    for (int i = 0; i < map->topology_nodes; i++) {
        topology_node_t *node = &map->topology[i];
        for (int c = 0; c < node->connection_count; c++) {
            fprintf(graph, "  \"%s\" -> \"%s\";\n", node->node_id, node->connections[c]);
        }
    }

    fprintf(graph, "}\n");
    fclose(graph);

    printf("[*] Network graph saved to: %s\n", output_file);
}

void print_network_summary(network_map_t *map) {
    printf("\n=== Network Discovery Summary ===\n");
    printf("Scan Duration: %ld seconds\n", map->scan_end - map->scan_start);
    printf("Total Hosts Scanned: %d\n", map->total_hosts);
    printf("Live Hosts Found: %d\n", map->alive_hosts);
    printf("Network Interfaces: %d\n", map->interface_count);
    printf("Routing Entries: %d\n", map->route_count);
    printf("ARP Entries: %d\n", map->arp_count);

    if (strlen(map->gateway_ip) > 0) {
        printf("Default Gateway: %s\n", map->gateway_ip);
    }

    if (strlen(map->dhcp_server) > 0) {
        printf("DHCP Server: %s\n", map->dhcp_server);
    }

    printf("DNS Servers: ");
    for (int i = 0; i < map->dns_count; i++) {
        printf("%s ", map->dns_servers[i]);
    }
    printf("\n");

    printf("\nLive Hosts:\n");
    for (int i = 0; i < map->alive_hosts && i < 20; i++) {
        network_host_t *host = &map->hosts[i];
        printf("  %s", host->ip_address);
        if (strlen(host->hostname) > 0) {
            printf(" (%s)", host->hostname);
        }
        if (strlen(host->mac_address) > 0) {
            printf(" [%s]", host->mac_address);
        }
        if (strlen(host->vendor) > 0) {
            printf(" - %s", host->vendor);
        }
        printf(" - %d ports open\n", host->port_count);
    }

    if (map->alive_hosts > 20) {
        printf("  ... and %d more hosts\n", map->alive_hosts - 20);
    }
}

void export_network_data(network_map_t *map, const char *format, const char *file) {
    if (strcmp(format, "json") == 0) {
        FILE *json_file = fopen(file, "w");
        if (!json_file) return;

        fprintf(json_file, "{\n");
        fprintf(json_file, "  \"scan_info\": {\n");
        fprintf(json_file, "    \"start_time\": %ld,\n", map->scan_start);
        fprintf(json_file, "    \"end_time\": %ld,\n", map->scan_end);
        fprintf(json_file, "    \"total_hosts\": %d,\n", map->total_hosts);
        fprintf(json_file, "    \"alive_hosts\": %d\n", map->alive_hosts);
        fprintf(json_file, "  },\n");

        fprintf(json_file, "  \"hosts\": [\n");
        for (int i = 0; i < map->alive_hosts; i++) {
            network_host_t *host = &map->hosts[i];
            fprintf(json_file, "    {\n");
            fprintf(json_file, "      \"ip\": \"%s\",\n", host->ip_address);
            fprintf(json_file, "      \"mac\": \"%s\",\n", host->mac_address);
            fprintf(json_file, "      \"hostname\": \"%s\",\n", host->hostname);
            fprintf(json_file, "      \"vendor\": \"%s\",\n", host->vendor);
            fprintf(json_file, "      \"os\": \"%s\",\n", host->os_fingerprint);
            fprintf(json_file, "      \"ports\": [");
            for (int p = 0; p < host->port_count; p++) {
                fprintf(json_file, "%d", host->open_ports[p]);
                if (p < host->port_count - 1) fprintf(json_file, ",");
            }
            fprintf(json_file, "]\n");
            fprintf(json_file, "    }");
            if (i < map->alive_hosts - 1) fprintf(json_file, ",");
            fprintf(json_file, "\n");
        }
        fprintf(json_file, "  ]\n");
        fprintf(json_file, "}\n");

        fclose(json_file);
    }

    printf("[*] Network data exported to: %s\n", file);
}