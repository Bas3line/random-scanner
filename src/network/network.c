#include "../../include/network/network.h"

int raw_socket_fd = -1;

unsigned short checksum(void *b, int len) {
    unsigned short *buf = b;
    unsigned int sum = 0;
    unsigned short result;

    while (len > 1) {
        sum += *buf++;
        len -= 2;
    }

    if (len == 1)
        sum += *(unsigned char*)buf << 8;

    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);

    result = ~sum;
    return result;
}

int init_raw_socket(void) {
    raw_socket_fd = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (raw_socket_fd < 0) {
        return -1;
    }

    int one = 1;
    const int *val = &one;
    if (setsockopt(raw_socket_fd, IPPROTO_IP, IP_HDRINCL, val, sizeof(one)) < 0) {
        close(raw_socket_fd);
        return -1;
    }

    return 0;
}

int craft_syn_packet(char *packet, const char *src_ip, const char *dst_ip, int src_port, int dst_port) {
    struct sockaddr_in sin;
    ip_header_t *ip_header = (ip_header_t *)packet;
    tcp_header_t *tcp_header = (tcp_header_t *)(packet + sizeof(ip_header_t));

    sin.sin_family = AF_INET;
    sin.sin_port = htons(dst_port);
    sin.sin_addr.s_addr = inet_addr(dst_ip);

    memset(packet, 0, 4096);

    ip_header->version_ihl = 0x45;
    ip_header->tos = 0;
    ip_header->tot_len = htons(sizeof(ip_header_t) + sizeof(tcp_header_t));
    ip_header->id = htons(54321);
    ip_header->frag_off = 0;
    ip_header->ttl = 255;
    ip_header->protocol = IPPROTO_TCP;
    ip_header->check = 0;
    ip_header->saddr = inet_addr(src_ip);
    ip_header->daddr = sin.sin_addr.s_addr;

    tcp_header->source = htons(src_port);
    tcp_header->dest = htons(dst_port);
    tcp_header->seq = htonl(1105024978);
    tcp_header->ack_seq = 0;
    tcp_header->doff = 5;
    tcp_header->syn = 1;
    tcp_header->window = htons(14600);
    tcp_header->check = 0;
    tcp_header->urg_ptr = 0;

    struct {
        unsigned int saddr;
        unsigned int daddr;
        unsigned char placeholder;
        unsigned char protocol;
        unsigned short tcp_length;
        tcp_header_t tcp;
    } pseudo_header;

    pseudo_header.saddr = ip_header->saddr;
    pseudo_header.daddr = ip_header->daddr;
    pseudo_header.placeholder = 0;
    pseudo_header.protocol = IPPROTO_TCP;
    pseudo_header.tcp_length = htons(sizeof(tcp_header_t));
    memcpy(&pseudo_header.tcp, tcp_header, sizeof(tcp_header_t));

    tcp_header->check = checksum(&pseudo_header, sizeof(pseudo_header));
    ip_header->check = checksum(packet, sizeof(ip_header_t));

    return sizeof(ip_header_t) + sizeof(tcp_header_t);
}

int send_raw_packet(int sockfd, const char *packet, int len, const char *dst_ip) {
    struct sockaddr_in sin;
    sin.sin_family = AF_INET;
    sin.sin_port = 0;
    sin.sin_addr.s_addr = inet_addr(dst_ip);

    return sendto(sockfd, packet, len, 0, (struct sockaddr *)&sin, sizeof(sin));
}

int tcp_connect_scan(const char *target, int port, int timeout) {
    int sockfd;
    struct sockaddr_in addr;
    struct timeval tv;
    fd_set fdset;
    int flags, result;

    sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) return -1;

    flags = fcntl(sockfd, F_GETFL, 0);
    fcntl(sockfd, F_SETFL, flags | O_NONBLOCK);

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr(target);

    result = connect(sockfd, (struct sockaddr *)&addr, sizeof(addr));

    if (result < 0 && errno != EINPROGRESS) {
        close(sockfd);
        return -1;
    }

    FD_ZERO(&fdset);
    FD_SET(sockfd, &fdset);
    tv.tv_sec = timeout / 1000;
    tv.tv_usec = (timeout % 1000) * 1000;

    result = select(sockfd + 1, NULL, &fdset, NULL, &tv);

    if (result == 1) {
        int so_error;
        socklen_t len = sizeof(so_error);
        getsockopt(sockfd, SOL_SOCKET, SO_ERROR, &so_error, &len);
        close(sockfd);
        return so_error == 0 ? 0 : -1;
    }

    close(sockfd);
    return -1;
}

int tcp_syn_scan(const char *target, int port, int timeout) {
    if (raw_socket_fd < 0) {
        if (init_raw_socket() != 0) {
            return tcp_connect_scan(target, port, timeout);
        }
    }

    char packet[4096];
    char *local_ip = get_local_ip();
    int src_port = rand() % 65000 + 1000;

    int packet_len = craft_syn_packet(packet, local_ip, target, src_port, port);
    if (send_raw_packet(raw_socket_fd, packet, packet_len, target) < 0) {
        return -1;
    }

    usleep(timeout * 1000);
    return 0;
}

int udp_scan(const char *target, int port, int timeout) {
    int sockfd;
    struct sockaddr_in addr;
    struct timeval tv;
    fd_set fdset;
    char buffer[1024];

    sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) return -1;

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr(target);

    if (sendto(sockfd, "test", 4, 0, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(sockfd);
        return -1;
    }

    FD_ZERO(&fdset);
    FD_SET(sockfd, &fdset);
    tv.tv_sec = timeout / 1000;
    tv.tv_usec = (timeout % 1000) * 1000;

    int result = select(sockfd + 1, &fdset, NULL, NULL, &tv);
    if (result > 0) {
        recv(sockfd, buffer, sizeof(buffer), 0);
    }

    close(sockfd);
    return result > 0 ? 0 : -1;
}

int stealth_scan(const char *target, int port, int timeout) {
    static int scan_methods[] = {1, 2, 3};
    int method = scan_methods[rand() % 3];

    switch (method) {
        case 1: return tcp_syn_scan(target, port, timeout);
        case 2: usleep(rand() % 50000); return tcp_connect_scan(target, port, timeout);
        case 3: return udp_scan(target, port, timeout);
        default: return tcp_connect_scan(target, port, timeout);
    }
}

int banner_grab(const char *target, int port, char *banner, int banner_size) {
    int sockfd;
    struct sockaddr_in addr;
    struct timeval tv;
    fd_set fdset;

    sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) return -1;

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr(target);

    tv.tv_sec = 3;
    tv.tv_usec = 0;
    setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    if (connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(sockfd);
        return -1;
    }

    if (port == 80 || port == 8080 || port == 8000) {
        send(sockfd, "HEAD / HTTP/1.1\r\nHost: ", 23, 0);
        send(sockfd, target, strlen(target), 0);
        send(sockfd, "\r\n\r\n", 4, 0);
    } else if (port == 443 || port == 8443) {
        send(sockfd, "GET / HTTP/1.1\r\nHost: ", 22, 0);
        send(sockfd, target, strlen(target), 0);
        send(sockfd, "\r\n\r\n", 4, 0);
    }

    FD_ZERO(&fdset);
    FD_SET(sockfd, &fdset);
    tv.tv_sec = 2;
    tv.tv_usec = 0;

    if (select(sockfd + 1, &fdset, NULL, NULL, &tv) > 0) {
        int bytes = recv(sockfd, banner, banner_size - 1, 0);
        if (bytes > 0) {
            banner[bytes] = '\0';
        }
    }

    close(sockfd);
    return 0;
}

int advanced_banner_grab(const char *target, int port, char *banner, int banner_size, const char *probe) {
    int sockfd;
    struct sockaddr_in addr;
    struct timeval tv;
    fd_set fdset;

    sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) return -1;

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr(target);

    tv.tv_sec = 5;
    tv.tv_usec = 0;
    setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    if (connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(sockfd);
        return -1;
    }

    if (probe) {
        send(sockfd, probe, strlen(probe), 0);
        usleep(100000);
    }

    FD_ZERO(&fdset);
    FD_SET(sockfd, &fdset);
    tv.tv_sec = 3;
    tv.tv_usec = 0;

    if (select(sockfd + 1, &fdset, NULL, NULL, &tv) > 0) {
        int bytes = recv(sockfd, banner, banner_size - 1, 0);
        if (bytes > 0) {
            banner[bytes] = '\0';
        }
    }

    close(sockfd);
    return 0;
}

char *get_local_ip(void) {
    static char ip[16];
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in serv;

    memset(&serv, 0, sizeof(serv));
    serv.sin_family = AF_INET;
    serv.sin_addr.s_addr = inet_addr("8.8.8.8");
    serv.sin_port = htons(53);

    int err = connect(sock, (const struct sockaddr *)&serv, sizeof(serv));
    if (err < 0) {
        strcpy(ip, "127.0.0.1");
    } else {
        struct sockaddr_in name;
        socklen_t namelen = sizeof(name);
        getsockname(sock, (struct sockaddr *)&name, &namelen);
        strcpy(ip, inet_ntoa(name.sin_addr));
    }

    close(sock);
    return ip;
}

int resolve_hostname(const char *hostname, char *ip) {
    struct hostent *host = gethostbyname(hostname);
    if (host == NULL) return -1;

    strcpy(ip, inet_ntoa(*((struct in_addr *)host->h_addr_list[0])));
    return 0;
}

int traceroute(const char *target, int max_hops) {
    int sockfd;
    struct sockaddr_in addr;
    char packet[1024];
    int ttl, hop;

    sockfd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (sockfd < 0) return -1;

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr(target);

    printf("[*] Traceroute to %s:\n", target);

    for (hop = 1; hop <= max_hops; hop++) {
        ttl = hop;
        setsockopt(sockfd, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl));

        struct timeval start, end;
        gettimeofday(&start, NULL);

        sendto(sockfd, packet, sizeof(packet), 0, (struct sockaddr *)&addr, sizeof(addr));

        gettimeofday(&end, NULL);
        double rtt = (end.tv_sec - start.tv_sec) * 1000.0 + (end.tv_usec - start.tv_usec) / 1000.0;

        printf("%2d  * * * (%.3fms)\n", hop, rtt);

        usleep(100000);
    }

    close(sockfd);
    return 0;
}

int port_knock(const char *target, int *ports, int port_count) {
    for (int i = 0; i < port_count; i++) {
        int sockfd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in addr;

        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(ports[i]);
        addr.sin_addr.s_addr = inet_addr(target);

        connect(sockfd, (struct sockaddr *)&addr, sizeof(addr));
        close(sockfd);

        usleep(100000);
    }

    return 0;
}