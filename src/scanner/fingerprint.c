#include "../../include/scanner/fingerprint.h"
#include "../../include/network/network.h"
#include <regex.h>

service_fingerprint_t service_fingerprints[5000];
os_fingerprint_t os_fingerprints[1000];
device_fingerprint_t device_fingerprints[2000];
service_probe_t service_probes[500];
tcp_fingerprint_t tcp_fingerprints[10000];

static int service_fp_count = 0;

int load_service_fingerprints(const char *filename) {
    FILE *fp = fopen(filename, "r");
    if (!fp) {
        service_fp_count = 0;

        strcpy(service_fingerprints[service_fp_count].name, "apache");
        strcpy(service_fingerprints[service_fp_count].pattern, "Server: Apache");
        strcpy(service_fingerprints[service_fp_count].version_regex, "Apache/([0-9.]+)");
        service_fingerprints[service_fp_count].confidence = 95;
        strcpy(service_fingerprints[service_fp_count].cpe, "cpe:/a:apache:http_server");
        service_fp_count++;

        strcpy(service_fingerprints[service_fp_count].name, "nginx");
        strcpy(service_fingerprints[service_fp_count].pattern, "Server: nginx");
        strcpy(service_fingerprints[service_fp_count].version_regex, "nginx/([0-9.]+)");
        service_fingerprints[service_fp_count].confidence = 95;
        strcpy(service_fingerprints[service_fp_count].cpe, "cpe:/a:nginx:nginx");
        service_fp_count++;

        strcpy(service_fingerprints[service_fp_count].name, "iis");
        strcpy(service_fingerprints[service_fp_count].pattern, "Server: Microsoft-IIS");
        strcpy(service_fingerprints[service_fp_count].version_regex, "Microsoft-IIS/([0-9.]+)");
        service_fingerprints[service_fp_count].confidence = 98;
        strcpy(service_fingerprints[service_fp_count].cpe, "cpe:/a:microsoft:iis");
        service_fp_count++;

        strcpy(service_fingerprints[service_fp_count].name, "openssh");
        strcpy(service_fingerprints[service_fp_count].pattern, "SSH-2.0-OpenSSH");
        strcpy(service_fingerprints[service_fp_count].version_regex, "OpenSSH_([0-9p.]+)");
        service_fingerprints[service_fp_count].confidence = 99;
        strcpy(service_fingerprints[service_fp_count].cpe, "cpe:/a:openbsd:openssh");
        service_fp_count++;

        strcpy(service_fingerprints[service_fp_count].name, "vsftpd");
        strcpy(service_fingerprints[service_fp_count].pattern, "220 (vsFTPd");
        strcpy(service_fingerprints[service_fp_count].version_regex, "vsFTPd ([0-9.]+)");
        service_fingerprints[service_fp_count].confidence = 97;
        strcpy(service_fingerprints[service_fp_count].cpe, "cpe:/a:beasts:vsftpd");
        service_fp_count++;

        strcpy(service_fingerprints[service_fp_count].name, "mysql");
        strcpy(service_fingerprints[service_fp_count].pattern, "mysql_native_password");
        strcpy(service_fingerprints[service_fp_count].version_regex, "([0-9.]+)-");
        service_fingerprints[service_fp_count].confidence = 90;
        strcpy(service_fingerprints[service_fp_count].cpe, "cpe:/a:mysql:mysql");
        service_fp_count++;

        strcpy(service_fingerprints[service_fp_count].name, "postgresql");
        strcpy(service_fingerprints[service_fp_count].pattern, "SCRAM-SHA-256");
        strcpy(service_fingerprints[service_fp_count].version_regex, "PostgreSQL ([0-9.]+)");
        service_fingerprints[service_fp_count].confidence = 88;
        strcpy(service_fingerprints[service_fp_count].cpe, "cpe:/a:postgresql:postgresql");
        service_fp_count++;

        return service_fp_count;
    }

    char line[1024];
    while (fgets(line, sizeof(line), fp) && service_fp_count < 5000) {
        if (line[0] == '#' || strlen(line) < 10) continue;

        char *name = strtok(line, "|");
        char *pattern = strtok(NULL, "|");
        char *version_regex = strtok(NULL, "|");
        char *confidence_str = strtok(NULL, "|");
        char *cpe = strtok(NULL, "|\n");

        if (name && pattern && version_regex && confidence_str) {
            strncpy(service_fingerprints[service_fp_count].name, name, 63);
            strncpy(service_fingerprints[service_fp_count].pattern, pattern, 511);
            strncpy(service_fingerprints[service_fp_count].version_regex, version_regex, 255);
            service_fingerprints[service_fp_count].confidence = atoi(confidence_str);
            if (cpe) {
                strncpy(service_fingerprints[service_fp_count].cpe, cpe, 127);
            }
            service_fp_count++;
        }
    }

    fclose(fp);
    return service_fp_count;
}

int fingerprint_service(const char *target, int port, char *service_name, char *version) {
    char banner[MAX_BANNER_SIZE];
    memset(banner, 0, sizeof(banner));

    if (banner_grab(target, port, banner, sizeof(banner)) != 0) {
        return -1;
    }

    for (int i = 0; i < service_fp_count; i++) {
        if (strstr(banner, service_fingerprints[i].pattern)) {
            strcpy(service_name, service_fingerprints[i].name);

            regex_t regex;
            regmatch_t matches[2];

            if (regcomp(&regex, service_fingerprints[i].version_regex, REG_EXTENDED) == 0) {
                if (regexec(&regex, banner, 2, matches, 0) == 0) {
                    int start = matches[1].rm_so;
                    int end = matches[1].rm_eo;
                    strncpy(version, banner + start, end - start);
                    version[end - start] = '\0';
                }
                regfree(&regex);
            }

            return service_fingerprints[i].confidence;
        }
    }

    return advanced_service_detection(target, port, service_name);
}

int advanced_service_detection(const char *target, int port, char *service_info) {
    char response[4096];
    memset(response, 0, sizeof(response));

    switch (port) {
        case 21:
            if (probe_ftp(target, port, response) == 0) {
                sprintf(service_info, "ftp %s", response);
                return 85;
            }
            break;
        case 22:
            if (probe_ssh(target, port, response) == 0) {
                sprintf(service_info, "ssh %s", response);
                return 95;
            }
            break;
        case 25:
            if (probe_smtp(target, port, response) == 0) {
                sprintf(service_info, "smtp %s", response);
                return 90;
            }
            break;
        case 53:
            if (probe_dns(target, port, response) == 0) {
                sprintf(service_info, "dns %s", response);
                return 80;
            }
            break;
        case 80:
        case 8080:
        case 8000:
            if (probe_http(target, port, response) == 0) {
                sprintf(service_info, "http %s", response);
                return 90;
            }
            break;
        case 161:
            if (probe_snmp(target, port, response) == 0) {
                sprintf(service_info, "snmp %s", response);
                return 75;
            }
            break;
        case 443:
        case 8443:
            if (probe_http(target, port, response) == 0) {
                sprintf(service_info, "https %s", response);
                return 90;
            }
            break;
        case 3306:
            if (probe_mysql(target, port, response) == 0) {
                sprintf(service_info, "mysql %s", response);
                return 88;
            }
            break;
        case 5432:
            if (probe_postgresql(target, port, response) == 0) {
                sprintf(service_info, "postgresql %s", response);
                return 88;
            }
            break;
        case 6379:
            if (probe_redis(target, port, response) == 0) {
                sprintf(service_info, "redis %s", response);
                return 85;
            }
            break;
        case 27017:
            if (probe_mongodb(target, port, response) == 0) {
                sprintf(service_info, "mongodb %s", response);
                return 85;
            }
            break;
        case 9200:
            if (probe_elasticsearch(target, port, response) == 0) {
                sprintf(service_info, "elasticsearch %s", response);
                return 90;
            }
            break;
        case 2376:
        case 2377:
            if (probe_docker(target, port, response) == 0) {
                sprintf(service_info, "docker %s", response);
                return 85;
            }
            break;
        case 6443:
        case 10250:
            if (probe_kubernetes(target, port, response) == 0) {
                sprintf(service_info, "kubernetes %s", response);
                return 80;
            }
            break;
    }

    strcpy(service_info, "unknown");
    return 0;
}

int probe_ssh(const char *target, int port, char *version) {
    char probe[] = "";
    return advanced_banner_grab(target, port, version, 1024, probe);
}

int probe_http(const char *target, int port, char *server_info) {
    char probe[] = "HEAD / HTTP/1.1\r\nHost: ";
    char full_probe[2048];
    snprintf(full_probe, sizeof(full_probe), "%s%s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n", probe, target);

    char response[4096];
    if (advanced_banner_grab(target, port, response, sizeof(response), full_probe) == 0) {
        char *server_line = strstr(response, "Server:");
        if (server_line) {
            char *end = strstr(server_line, "\r\n");
            if (end) {
                *end = '\0';
                strcpy(server_info, server_line + 8);
                return 0;
            }
        }

        if (strstr(response, "HTTP/")) {
            strcpy(server_info, "HTTP Server (unknown)");
            return 0;
        }
    }
    return -1;
}

int probe_ftp(const char *target, int port, char *version) {
    char probe[] = "";
    char response[1024];
    if (advanced_banner_grab(target, port, response, sizeof(response), probe) == 0) {
        if (strstr(response, "220")) {
            strcpy(version, response);
            return 0;
        }
    }
    return -1;
}

int probe_smtp(const char *target, int port, char *version) {
    char probe[] = "HELO test\r\n";
    char response[1024];
    if (advanced_banner_grab(target, port, response, sizeof(response), probe) == 0) {
        if (strstr(response, "220") || strstr(response, "250")) {
            strcpy(version, response);
            return 0;
        }
    }
    return -1;
}

int probe_dns(const char *target, int port, char *version) {
    unsigned char query[] = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x07, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e,
        0x04, 0x62, 0x69, 0x6e, 0x64,
        0x00, 0x00, 0x10, 0x00, 0x03
    };

    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) return -1;

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr(target);

    if (sendto(sockfd, query, sizeof(query), 0, (struct sockaddr *)&addr, sizeof(addr)) > 0) {
        char response[512];
        struct timeval tv = {2, 0};
        setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        if (recv(sockfd, response, sizeof(response), 0) > 0) {
            strcpy(version, "DNS Server");
            close(sockfd);
            return 0;
        }
    }

    close(sockfd);
    return -1;
}

int probe_snmp(const char *target, int port, char *version) {
    unsigned char snmp_get[] = {
        0x30, 0x26, 0x02, 0x01, 0x00, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63,
        0xa0, 0x19, 0x02, 0x04, 0x00, 0x00, 0x00, 0x01, 0x02, 0x01, 0x00, 0x30, 0x0e,
        0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00
    };

    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) return -1;

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr(target);

    if (sendto(sockfd, snmp_get, sizeof(snmp_get), 0, (struct sockaddr *)&addr, sizeof(addr)) > 0) {
        char response[1024];
        struct timeval tv = {3, 0};
        setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        if (recv(sockfd, response, sizeof(response), 0) > 0) {
            strcpy(version, "SNMP Agent");
            close(sockfd);
            return 0;
        }
    }

    close(sockfd);
    return -1;
}

int probe_mysql(const char *target, int port, char *version) {
    char response[1024];
    if (advanced_banner_grab(target, port, response, sizeof(response), "") == 0) {
        if (response[0] == 0x0a || strstr(response, "mysql")) {
            strcpy(version, "MySQL Server");
            return 0;
        }
    }
    return -1;
}

int probe_postgresql(const char *target, int port, char *version) {
    unsigned char startup[] = {
        0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f
    };

    char response[1024];
    if (advanced_banner_grab(target, port, response, sizeof(response), (char*)startup) == 0) {
        if (response[0] == 'R' || strstr(response, "postgres")) {
            strcpy(version, "PostgreSQL Server");
            return 0;
        }
    }
    return -1;
}

int probe_redis(const char *target, int port, char *version) {
    char probe[] = "INFO\r\n";
    char response[1024];
    if (advanced_banner_grab(target, port, response, sizeof(response), probe) == 0) {
        if (strstr(response, "redis_version")) {
            strcpy(version, "Redis Server");
            return 0;
        }
    }
    return -1;
}

int probe_mongodb(const char *target, int port, char *version) {
    char response[1024];
    if (advanced_banner_grab(target, port, response, sizeof(response), "") == 0) {
        if (strstr(response, "MongoDB") || response[0] == 0x3f) {
            strcpy(version, "MongoDB Server");
            return 0;
        }
    }
    return -1;
}

int probe_elasticsearch(const char *target, int port, char *version) {
    char probe[] = "GET / HTTP/1.1\r\nHost: ";
    char full_probe[1024];
    snprintf(full_probe, sizeof(full_probe), "%s%s\r\n\r\n", probe, target);

    char response[2048];
    if (advanced_banner_grab(target, port, response, sizeof(response), full_probe) == 0) {
        if (strstr(response, "elasticsearch") || strstr(response, "lucene_version")) {
            strcpy(version, "Elasticsearch");
            return 0;
        }
    }
    return -1;
}

int probe_docker(const char *target, int port, char *version) {
    char probe[] = "GET /version HTTP/1.1\r\nHost: ";
    char full_probe[1024];
    snprintf(full_probe, sizeof(full_probe), "%s%s\r\n\r\n", probe, target);

    char response[2048];
    if (advanced_banner_grab(target, port, response, sizeof(response), full_probe) == 0) {
        if (strstr(response, "Docker") || strstr(response, "ApiVersion")) {
            strcpy(version, "Docker API");
            return 0;
        }
    }
    return -1;
}

int probe_kubernetes(const char *target, int port, char *version) {
    char probe[] = "GET /version HTTP/1.1\r\nHost: ";
    char full_probe[1024];
    snprintf(full_probe, sizeof(full_probe), "%s%s\r\n\r\n", probe, target);

    char response[2048];
    if (advanced_banner_grab(target, port, response, sizeof(response), full_probe) == 0) {
        if (strstr(response, "kubernetes") || strstr(response, "gitVersion")) {
            strcpy(version, "Kubernetes API");
            return 0;
        }
    }
    return -1;
}