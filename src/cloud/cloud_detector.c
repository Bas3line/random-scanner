#include "../../include/cloud/cloud_detector.h"
#include "../../include/network/network.h"

typedef struct {
    char provider_name[64];
    char service_endpoint[256];
    char detection_method[128];
    char api_endpoint[512];
    int default_port;
    char signature[256];
} cloud_service_signature_t;

typedef struct {
    char metadata_url[256];
    char auth_header[128];
    char instance_id_path[256];
    char region_path[256];
    char instance_type_path[256];
} cloud_metadata_config_t;

static cloud_service_signature_t aws_signatures[] = {
    {"AWS", "*.amazonaws.com", "hostname", "https://amazonaws.com", 443, "ec2"},
    {"AWS", "*.compute.amazonaws.com", "hostname", "https://ec2.amazonaws.com", 443, "compute"},
    {"AWS", "*.s3.amazonaws.com", "hostname", "https://s3.amazonaws.com", 443, "s3"},
    {"AWS", "*.rds.amazonaws.com", "hostname", "https://rds.amazonaws.com", 443, "rds"},
    {"AWS", "*.elb.amazonaws.com", "hostname", "https://elb.amazonaws.com", 443, "elb"},
    {"AWS", "*.cloudfront.net", "hostname", "https://cloudfront.net", 443, "cloudfront"},
    {"AWS", "*.execute-api.*.amazonaws.com", "hostname", "https://apigateway.amazonaws.com", 443, "api_gateway"},
    {"AWS", "*.lambda.amazonaws.com", "hostname", "https://lambda.amazonaws.com", 443, "lambda"},
    {"AWS", "*.dynamodb.*.amazonaws.com", "hostname", "https://dynamodb.amazonaws.com", 443, "dynamodb"},
    {"AWS", "*.redshift.*.amazonaws.com", "hostname", "https://redshift.amazonaws.com", 443, "redshift"}
};

static cloud_service_signature_t azure_signatures[] = {
    {"Azure", "*.cloudapp.azure.com", "hostname", "https://azure.microsoft.com", 443, "vm"},
    {"Azure", "*.azurewebsites.net", "hostname", "https://azure.microsoft.com", 443, "app_service"},
    {"Azure", "*.blob.core.windows.net", "hostname", "https://azure.microsoft.com", 443, "blob_storage"},
    {"Azure", "*.database.windows.net", "hostname", "https://azure.microsoft.com", 443, "sql_database"},
    {"Azure", "*.redis.cache.windows.net", "hostname", "https://azure.microsoft.com", 443, "redis_cache"},
    {"Azure", "*.servicebus.windows.net", "hostname", "https://azure.microsoft.com", 443, "service_bus"},
    {"Azure", "*.azureedge.net", "hostname", "https://azure.microsoft.com", 443, "cdn"},
    {"Azure", "*.trafficmanager.net", "hostname", "https://azure.microsoft.com", 443, "traffic_manager"},
    {"Azure", "*.vault.azure.net", "hostname", "https://azure.microsoft.com", 443, "key_vault"},
    {"Azure", "*.search.windows.net", "hostname", "https://azure.microsoft.com", 443, "search"}
};

static cloud_service_signature_t gcp_signatures[] = {
    {"GCP", "*.googleusercontent.com", "hostname", "https://cloud.google.com", 443, "compute"},
    {"GCP", "*.appspot.com", "hostname", "https://cloud.google.com", 443, "app_engine"},
    {"GCP", "*.storage.googleapis.com", "hostname", "https://cloud.google.com", 443, "cloud_storage"},
    {"GCP", "*.sql.goog", "hostname", "https://cloud.google.com", 443, "cloud_sql"},
    {"GCP", "*.cloudfunctions.net", "hostname", "https://cloud.google.com", 443, "cloud_functions"},
    {"GCP", "*.run.app", "hostname", "https://cloud.google.com", 443, "cloud_run"},
    {"GCP", "*.firebaseapp.com", "hostname", "https://cloud.google.com", 443, "firebase"},
    {"GCP", "*.web.app", "hostname", "https://cloud.google.com", 443, "firebase_hosting"},
    {"GCP", "*.cloudsql.goog", "hostname", "https://cloud.google.com", 443, "cloud_sql"},
    {"GCP", "*.bigquery.googleapis.com", "hostname", "https://cloud.google.com", 443, "bigquery"}
};

static cloud_metadata_config_t metadata_configs[] = {
    {
        "http://169.254.169.254/latest/meta-data/",
        "",
        "instance-id",
        "placement/availability-zone",
        "instance-type"
    },
    {
        "http://169.254.169.254/metadata/instance/",
        "Metadata:true",
        "compute/vmId",
        "compute/location",
        "compute/vmSize"
    },
    {
        "http://169.254.169.254/computeMetadata/v1/instance/",
        "Metadata-Flavor: Google",
        "id",
        "zone",
        "machine-type"
    }
};

int detect_cloud_provider(const char *target, cloud_detection_result_t *result) {
    memset(result, 0, sizeof(cloud_detection_result_t));
    strcpy(result->target, target);

    if (detect_aws_services(target, result) > 0) {
        strcpy(result->primary_provider, "AWS");
    } else if (detect_azure_services(target, result) > 0) {
        strcpy(result->primary_provider, "Azure");
    } else if (detect_gcp_services(target, result) > 0) {
        strcpy(result->primary_provider, "GCP");
    } else {
        detect_other_cloud_providers(target, result);
    }

    if (strlen(result->primary_provider) > 0) {
        query_cloud_metadata(target, result);
        enumerate_cloud_services(target, result);
        check_cloud_security_misconfigurations(target, result);
    }

    return strlen(result->primary_provider) > 0 ? 0 : -1;
}

int detect_aws_services(const char *target, cloud_detection_result_t *result) {
    int aws_services_found = 0;
    int signature_count = sizeof(aws_signatures) / sizeof(cloud_service_signature_t);

    for (int i = 0; i < signature_count; i++) {
        if (match_hostname_pattern(target, aws_signatures[i].service_endpoint)) {
            cloud_service_info_t *service = &result->services[result->service_count++];
            strcpy(service->provider, "AWS");
            strcpy(service->service_name, aws_signatures[i].signature);
            strcpy(service->endpoint, target);
            service->port = aws_signatures[i].default_port;
            service->confidence_score = 90;
            aws_services_found++;
        }
    }

    if (aws_services_found > 0) {
        strcpy(result->primary_provider, "AWS");
        result->confidence_score = 85 + (aws_services_found * 5);
    }

    return aws_services_found;
}

int detect_azure_services(const char *target, cloud_detection_result_t *result) {
    int azure_services_found = 0;
    int signature_count = sizeof(azure_signatures) / sizeof(cloud_service_signature_t);

    for (int i = 0; i < signature_count; i++) {
        if (match_hostname_pattern(target, azure_signatures[i].service_endpoint)) {
            cloud_service_info_t *service = &result->services[result->service_count++];
            strcpy(service->provider, "Azure");
            strcpy(service->service_name, azure_signatures[i].signature);
            strcpy(service->endpoint, target);
            service->port = azure_signatures[i].default_port;
            service->confidence_score = 88;
            azure_services_found++;
        }
    }

    if (azure_services_found > 0) {
        strcpy(result->primary_provider, "Azure");
        result->confidence_score = 85 + (azure_services_found * 5);
    }

    return azure_services_found;
}

int detect_gcp_services(const char *target, cloud_detection_result_t *result) {
    int gcp_services_found = 0;
    int signature_count = sizeof(gcp_signatures) / sizeof(cloud_service_signature_t);

    for (int i = 0; i < signature_count; i++) {
        if (match_hostname_pattern(target, gcp_signatures[i].service_endpoint)) {
            cloud_service_info_t *service = &result->services[result->service_count++];
            strcpy(service->provider, "GCP");
            strcpy(service->service_name, gcp_signatures[i].signature);
            strcpy(service->endpoint, target);
            service->port = gcp_signatures[i].default_port;
            service->confidence_score = 87;
            gcp_services_found++;
        }
    }

    if (gcp_services_found > 0) {
        strcpy(result->primary_provider, "GCP");
        result->confidence_score = 85 + (gcp_services_found * 5);
    }

    return gcp_services_found;
}

int detect_other_cloud_providers(const char *target, cloud_detection_result_t *result) {
    struct {
        char provider[32];
        char pattern[128];
        char service[64];
    } other_providers[] = {
        {"DigitalOcean", "*.digitaloceanspaces.com", "Spaces"},
        {"DigitalOcean", "*.ondigitalocean.app", "App Platform"},
        {"Linode", "*.linode.com", "Compute Instance"},
        {"Vultr", "*.vultr.com", "VPS"},
        {"Hetzner", "*.hetzner-cloud.de", "Cloud Server"},
        {"Scaleway", "*.scw.cloud", "Instance"},
        {"OVH", "*.ovh.net", "VPS"},
        {"Alibaba", "*.aliyuncs.com", "ECS"},
        {"Oracle", "*.oraclecloud.com", "Compute"},
        {"IBM", "*.cloud.ibm.com", "Virtual Server"},
        {"Cloudflare", "*.workers.dev", "Workers"},
        {"Vercel", "*.vercel.app", "Deployment"},
        {"Netlify", "*.netlify.app", "Site"},
        {"Heroku", "*.herokuapp.com", "App"}
    };

    int provider_count = sizeof(other_providers) / sizeof(other_providers[0]);

    for (int i = 0; i < provider_count; i++) {
        if (match_hostname_pattern(target, other_providers[i].pattern)) {
            strcpy(result->primary_provider, other_providers[i].provider);

            cloud_service_info_t *service = &result->services[result->service_count++];
            strcpy(service->provider, other_providers[i].provider);
            strcpy(service->service_name, other_providers[i].service);
            strcpy(service->endpoint, target);
            service->port = 443;
            service->confidence_score = 80;

            result->confidence_score = 75;
            return 1;
        }
    }

    return 0;
}

int match_hostname_pattern(const char *hostname, const char *pattern) {
    if (pattern[0] == '*') {
        const char *suffix = pattern + 1;
        int hostname_len = strlen(hostname);
        int suffix_len = strlen(suffix);

        if (hostname_len >= suffix_len) {
            return strcmp(hostname + hostname_len - suffix_len, suffix) == 0;
        }
    } else {
        return strcmp(hostname, pattern) == 0;
    }

    return 0;
}

int query_cloud_metadata(const char *target, cloud_detection_result_t *result) {
    (void)target; 
    printf("[*] Attempting to query cloud metadata services\n");

    for (int i = 0; i < 3; i++) {
        cloud_metadata_config_t *config = &metadata_configs[i];

        if (query_metadata_endpoint(config->metadata_url, config->auth_header,
                                  config->instance_id_path, result->instance_id)) {
            strcpy(result->metadata_accessible, "Yes");

            query_metadata_endpoint(config->metadata_url, config->auth_header,
                                  config->region_path, result->region);

            query_metadata_endpoint(config->metadata_url, config->auth_header,
                                  config->instance_type_path, result->instance_type);

            return 1;
        }
    }

    strcpy(result->metadata_accessible, "No");
    return 0;
}

int query_metadata_endpoint(const char *base_url, const char *auth_header,
                           const char *path, char *result_buffer) {
    int sockfd;
    struct sockaddr_in addr;
    struct hostent *host;

    char full_url[512];
    snprintf(full_url, sizeof(full_url), "%s%s", base_url, path);

    char hostname[256];
    char path_part[256];
    if (sscanf(full_url, "http://%255[^/]%255s", hostname, path_part) != 2) {
        return 0;
    }

    host = gethostbyname(hostname);
    if (!host) return 0;

    sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) return 0;

    addr.sin_family = AF_INET;
    addr.sin_port = htons(80);
    memcpy(&addr.sin_addr, host->h_addr, host->h_length);

    struct timeval tv = {3, 0};
    setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        char http_request[1024];
        char path_part[256];
        sscanf(full_url, "http://%255[^/]%255s", hostname, path_part);

        if (strlen(auth_header) > 0) {
            snprintf(http_request, sizeof(http_request),
                "GET %s HTTP/1.1\r\n"
                "Host: %s\r\n"
                "%s\r\n"
                "Connection: close\r\n\r\n",
                path_part, hostname, auth_header);
        } else {
            snprintf(http_request, sizeof(http_request),
                "GET %s HTTP/1.1\r\n"
                "Host: %s\r\n"
                "Connection: close\r\n\r\n",
                path_part, hostname);
        }

        send(sockfd, http_request, strlen(http_request), 0);

        char response[2048];
        int bytes = recv(sockfd, response, sizeof(response) - 1, 0);

        if (bytes > 0) {
            response[bytes] = '\0';
            char *body = strstr(response, "\r\n\r\n");
            if (body && strstr(response, "200 OK")) {
                body += 4;
                strncpy(result_buffer, body, 127);
                result_buffer[127] = '\0';

                char *newline = strchr(result_buffer, '\n');
                if (newline) *newline = '\0';

                close(sockfd);
                return 1;
            }
        }
    }

    close(sockfd);
    return 0;
}

int enumerate_cloud_services(const char *target, cloud_detection_result_t *result) {
    printf("[*] Enumerating cloud services for %s\n", target);

    if (strcmp(result->primary_provider, "AWS") == 0) {
        enumerate_aws_services(target, result);
    } else if (strcmp(result->primary_provider, "Azure") == 0) {
        enumerate_azure_services(target, result);
    } else if (strcmp(result->primary_provider, "GCP") == 0) {
        enumerate_gcp_services(target, result);
    }

    check_common_cloud_ports(target, result);

    return result->service_count;
}

int enumerate_aws_services(const char *target, cloud_detection_result_t *result) {
    int services_found = 0;

    struct {
        int port;
        char service_name[64];
        char description[128];
    } aws_ports[] = {
        {80, "HTTP", "Web service or load balancer"},
        {443, "HTTPS", "Secure web service or API"},
        {22, "SSH", "EC2 instance access"},
        {3389, "RDP", "Windows EC2 instance"},
        {3306, "MySQL", "RDS MySQL database"},
        {5432, "PostgreSQL", "RDS PostgreSQL database"},
        {1433, "SQL Server", "RDS SQL Server database"},
        {5439, "Redshift", "Data warehouse"},
        {6379, "Redis", "ElastiCache Redis"},
        {11211, "Memcached", "ElastiCache Memcached"},
        {2049, "NFS", "EFS file system"},
        {2181, "Zookeeper", "MSK Kafka"},
        {9092, "Kafka", "MSK Kafka broker"}
    };

    int port_count = sizeof(aws_ports) / sizeof(aws_ports[0]);

    for (int i = 0; i < port_count; i++) {
        if (tcp_connect_scan(target, aws_ports[i].port, 2000) == 0) {
            if (result->service_count < MAX_CLOUD_SERVICES) {
                cloud_service_info_t *service = &result->services[result->service_count++];
                strcpy(service->provider, "AWS");
                strcpy(service->service_name, aws_ports[i].service_name);
                strcpy(service->endpoint, target);
                service->port = aws_ports[i].port;
                strcpy(service->description, aws_ports[i].description);
                service->confidence_score = 70;
                services_found++;
            }
        }
    }

    return services_found;
}

int enumerate_azure_services(const char *target, cloud_detection_result_t *result) {
    int services_found = 0;

    struct {
        int port;
        char service_name[64];
        char description[128];
    } azure_ports[] = {
        {80, "HTTP", "App Service or VM web server"},
        {443, "HTTPS", "App Service or VM HTTPS"},
        {22, "SSH", "Linux VM access"},
        {3389, "RDP", "Windows VM access"},
        {1433, "SQL Server", "Azure SQL Database"},
        {5432, "PostgreSQL", "Azure Database for PostgreSQL"},
        {3306, "MySQL", "Azure Database for MySQL"},
        {6380, "Redis SSL", "Azure Cache for Redis"},
        {6379, "Redis", "Azure Cache for Redis"},
        {443, "Key Vault", "Azure Key Vault"},
        {443, "Storage", "Azure Storage Account"},
        {10001, "Service Fabric", "Azure Service Fabric"}
    };

    int port_count = sizeof(azure_ports) / sizeof(azure_ports[0]);

    for (int i = 0; i < port_count; i++) {
        if (tcp_connect_scan(target, azure_ports[i].port, 2000) == 0) {
            if (result->service_count < MAX_CLOUD_SERVICES) {
                cloud_service_info_t *service = &result->services[result->service_count++];
                strcpy(service->provider, "Azure");
                strcpy(service->service_name, azure_ports[i].service_name);
                strcpy(service->endpoint, target);
                service->port = azure_ports[i].port;
                strcpy(service->description, azure_ports[i].description);
                service->confidence_score = 70;
                services_found++;
            }
        }
    }

    return services_found;
}

int enumerate_gcp_services(const char *target, cloud_detection_result_t *result) {
    int services_found = 0;

    struct {
        int port;
        char service_name[64];
        char description[128];
    } gcp_ports[] = {
        {80, "HTTP", "Compute Engine or App Engine"},
        {443, "HTTPS", "Compute Engine or App Engine"},
        {22, "SSH", "Compute Engine instance"},
        {3389, "RDP", "Windows Compute Engine"},
        {3306, "MySQL", "Cloud SQL MySQL"},
        {5432, "PostgreSQL", "Cloud SQL PostgreSQL"},
        {1433, "SQL Server", "Cloud SQL SQL Server"},
        {6379, "Redis", "Memorystore Redis"},
        {11211, "Memcached", "Memorystore Memcached"},
        {8080, "HTTP Alt", "App Engine flexible"},
        {8443, "HTTPS Alt", "GKE or custom app"}
    };

    int port_count = sizeof(gcp_ports) / sizeof(gcp_ports[0]);

    for (int i = 0; i < port_count; i++) {
        if (tcp_connect_scan(target, gcp_ports[i].port, 2000) == 0) {
            if (result->service_count < MAX_CLOUD_SERVICES) {
                cloud_service_info_t *service = &result->services[result->service_count++];
                strcpy(service->provider, "GCP");
                strcpy(service->service_name, gcp_ports[i].service_name);
                strcpy(service->endpoint, target);
                service->port = gcp_ports[i].port;
                strcpy(service->description, gcp_ports[i].description);
                service->confidence_score = 70;
                services_found++;
            }
        }
    }

    return services_found;
}

int check_common_cloud_ports(const char *target, cloud_detection_result_t *result) {
    int additional_services = 0;

    int common_ports[] = {
        21, 23, 25, 53, 110, 143, 993, 995, 587, 465,
        135, 139, 445, 1521, 1522, 1433, 3306, 5432,
        6379, 27017, 5984, 9200, 9300, 5601, 3000,
        8000, 8080, 8443, 8888, 9000, 9090, 9443
    };

    int port_count = sizeof(common_ports) / sizeof(common_ports[0]);

    for (int i = 0; i < port_count && result->service_count < MAX_CLOUD_SERVICES; i++) {
        if (tcp_connect_scan(target, common_ports[i], 1000) == 0) {
            int already_found = 0;
            for (int j = 0; j < result->service_count; j++) {
                if (result->services[j].port == common_ports[i]) {
                    already_found = 1;
                    break;
                }
            }

            if (!already_found) {
                cloud_service_info_t *service = &result->services[result->service_count++];
                strcpy(service->provider, result->primary_provider);
                snprintf(service->service_name, sizeof(service->service_name),
                        "Port %d", common_ports[i]);
                strcpy(service->endpoint, target);
                service->port = common_ports[i];
                strcpy(service->description, "Additional service detected");
                service->confidence_score = 50;
                additional_services++;
            }
        }
    }

    return additional_services;
}

int check_cloud_security_misconfigurations(const char *target, cloud_detection_result_t *result) {
    printf("[*] Checking for cloud security misconfigurations\n");

    result->security_issue_count = 0;

    check_open_s3_buckets(target, result);
    check_exposed_databases(target, result);
    check_weak_security_groups(target, result);
    check_missing_encryption(target, result);
    check_public_snapshots(target, result);

    return result->security_issue_count;
}

int check_open_s3_buckets(const char *target, cloud_detection_result_t *result) {
    if (strstr(target, "s3") == NULL && strstr(target, "amazonaws.com") == NULL) {
        return 0;
    }

    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) return 0;

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(443);
    addr.sin_addr.s_addr = inet_addr(target);

    if (connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        char http_request[] = "GET / HTTP/1.1\r\nHost: bucket.s3.amazonaws.com\r\n\r\n";
        send(sockfd, http_request, strlen(http_request), 0);

        char response[2048];
        int bytes = recv(sockfd, response, sizeof(response), 0);

        if (bytes > 0 && strstr(response, "ListBucketResult")) {
            if (result->security_issue_count < MAX_SECURITY_ISSUES) {
                cloud_security_issue_t *issue = &result->security_issues[result->security_issue_count++];
                strcpy(issue->issue_type, "Open S3 Bucket");
                strcpy(issue->description, "S3 bucket allows public read access");
                issue->severity = SEVERITY_HIGH;
                strcpy(issue->affected_resource, target);
            }
        }
    }

    close(sockfd);
    return 0;
}

int check_exposed_databases(const char *target, cloud_detection_result_t *result) {
    int database_ports[] = {3306, 5432, 1433, 27017, 6379, 9200, 5984};
    int port_count = sizeof(database_ports) / sizeof(database_ports[0]);

    for (int i = 0; i < port_count; i++) {
        if (tcp_connect_scan(target, database_ports[i], 2000) == 0) {
            if (result->security_issue_count < MAX_SECURITY_ISSUES) {
                cloud_security_issue_t *issue = &result->security_issues[result->security_issue_count++];
                strcpy(issue->issue_type, "Exposed Database");
                snprintf(issue->description, sizeof(issue->description),
                        "Database service on port %d is publicly accessible", database_ports[i]);
                issue->severity = SEVERITY_CRITICAL;
                strcpy(issue->affected_resource, target);
            }
        }
    }

    return 0;
}

int check_weak_security_groups(const char *target, cloud_detection_result_t *result) {
    int sensitive_ports[] = {22, 3389, 1433, 3306, 5432};
    int port_count = sizeof(sensitive_ports) / sizeof(sensitive_ports[0]);
    int exposed_ports = 0;

    for (int i = 0; i < port_count; i++) {
        if (tcp_connect_scan(target, sensitive_ports[i], 1000) == 0) {
            exposed_ports++;
        }
    }

    if (exposed_ports >= 2) {
        if (result->security_issue_count < MAX_SECURITY_ISSUES) {
            cloud_security_issue_t *issue = &result->security_issues[result->security_issue_count++];
            strcpy(issue->issue_type, "Weak Security Groups");
            strcpy(issue->description, "Multiple sensitive ports are publicly accessible");
            issue->severity = SEVERITY_HIGH;
            strcpy(issue->affected_resource, target);
        }
    }

    return exposed_ports;
}

int check_missing_encryption(const char *target, cloud_detection_result_t *result) {
    if (tcp_connect_scan(target, 80, 1000) == 0 &&
        tcp_connect_scan(target, 443, 1000) != 0) {

        if (result->security_issue_count < MAX_SECURITY_ISSUES) {
            cloud_security_issue_t *issue = &result->security_issues[result->security_issue_count++];
            strcpy(issue->issue_type, "Missing Encryption");
            strcpy(issue->description, "HTTP service without HTTPS encryption");
            issue->severity = SEVERITY_MEDIUM;
            strcpy(issue->affected_resource, target);
        }
        return 1;
    }

    return 0;
}

int check_public_snapshots(const char *target, cloud_detection_result_t *result) {
    (void)target; (void)result; 
    return 0;
}