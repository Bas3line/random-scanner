#ifndef CLOUD_DETECTOR_H
#define CLOUD_DETECTOR_H

#include "../core/scanner.h"

#define MAX_CLOUD_SERVICES 100
#define MAX_SECURITY_ISSUES 50

typedef struct {
    char provider[32];
    char service_name[64];
    char endpoint[256];
    int port;
    char description[256];
    int confidence_score;
    char version[64];
    char region[32];
} cloud_service_info_t;

typedef struct {
    char issue_type[64];
    char description[256];
    int severity;
    char affected_resource[256];
    char remediation[512];
} cloud_security_issue_t;

typedef struct {
    char target[256];
    char primary_provider[32];
    int confidence_score;
    char instance_id[64];
    char region[64];
    char instance_type[64];
    char metadata_accessible[8];
    cloud_service_info_t services[MAX_CLOUD_SERVICES];
    int service_count;
    cloud_security_issue_t security_issues[MAX_SECURITY_ISSUES];
    int security_issue_count;
} cloud_detection_result_t;

int detect_cloud_provider(const char *target, cloud_detection_result_t *result);
int detect_aws_services(const char *target, cloud_detection_result_t *result);
int detect_azure_services(const char *target, cloud_detection_result_t *result);
int detect_gcp_services(const char *target, cloud_detection_result_t *result);
int detect_other_cloud_providers(const char *target, cloud_detection_result_t *result);
int match_hostname_pattern(const char *hostname, const char *pattern);

int query_cloud_metadata(const char *target, cloud_detection_result_t *result);
int query_metadata_endpoint(const char *base_url, const char *auth_header, const char *path, char *result_buffer);

int enumerate_cloud_services(const char *target, cloud_detection_result_t *result);
int enumerate_aws_services(const char *target, cloud_detection_result_t *result);
int enumerate_azure_services(const char *target, cloud_detection_result_t *result);
int enumerate_gcp_services(const char *target, cloud_detection_result_t *result);
int check_common_cloud_ports(const char *target, cloud_detection_result_t *result);

int check_cloud_security_misconfigurations(const char *target, cloud_detection_result_t *result);
int check_open_s3_buckets(const char *target, cloud_detection_result_t *result);
int check_exposed_databases(const char *target, cloud_detection_result_t *result);
int check_weak_security_groups(const char *target, cloud_detection_result_t *result);
int check_missing_encryption(const char *target, cloud_detection_result_t *result);
int check_public_snapshots(const char *target, cloud_detection_result_t *result);

#endif