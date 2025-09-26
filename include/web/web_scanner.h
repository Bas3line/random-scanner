#ifndef WEB_SCANNER_H
#define WEB_SCANNER_H

#include "../core/scanner.h"
#include <curl/curl.h>

typedef struct {
    char *data;
    size_t size;
} http_response_t;

typedef struct {
    char url[512];
    int status_code;
    char server[128];
    char powered_by[128];
    char framework[128];
    char cms[128];
    char technologies[1024];
    char title[256];
    long response_time;
    size_t content_length;
    char content_type[128];
    char location[512];
    char cookies[2048];
    char headers[4096];
    int has_waf;
    char waf_type[128];
} web_info_t;

typedef struct {
    char vulnerability[128];
    char description[512];
    char payload[1024];
    char evidence[2048];
    int severity;
    char cwe[16];
    char reference[512];
} web_vulnerability_t;

typedef struct {
    char directory[256];
    int status_code;
    long size;
    char type[64];
} directory_entry_t;

typedef struct {
    char target[256];
    int port;
    char scheme[8];
    web_info_t info;
    web_vulnerability_t *vulnerabilities;
    int vuln_count;
    directory_entry_t *directories;
    int dir_count;
    char *forms;
    int form_count;
    char *javascript_files[100];
    int js_file_count;
    int security_headers_score;
    int is_https;
    int has_admin_panel;
    int has_login_form;
    int has_file_upload;
    int cookies_secure;
    int session_fixation_vuln;
} web_scan_result_t;

extern const char *common_directories[];
extern const char *common_files[];
extern const char *admin_paths[];
extern const char *backup_extensions[];
extern const char *sql_injection_payloads[];
extern const char *xss_payloads[];
extern const char *command_injection_payloads[];
extern const char *directory_traversal_payloads[];

int init_web_scanner(void);
void cleanup_web_scanner(void);
int scan_web_application(const char *target, int port, web_scan_result_t *result);
int perform_directory_bruteforce(const char *base_url, directory_entry_t **directories, int *count);
int detect_cms_framework(const char *url, web_info_t *info);
int detect_waf(const char *url, web_info_t *info);
int analyze_security_headers(const char *url, int *score);
int test_sql_injection(const char *url, web_vulnerability_t **vulns, int *count);
int test_xss_vulnerabilities(const char *url, web_vulnerability_t **vulns, int *count);
int test_command_injection(const char *url, web_vulnerability_t **vulns, int *count);
int test_directory_traversal(const char *url, web_vulnerability_t **vulns, int *count);
int test_file_inclusion(const char *url, web_vulnerability_t **vulns, int *count);
int test_xxe_vulnerability(const char *url, web_vulnerability_t **vulns, int *count);
int test_csrf_protection(const char *url, web_vulnerability_t **vulns, int *count);
int test_clickjacking(const char *url, web_vulnerability_t **vulns, int *count);
int analyze_forms(const char *url, char **forms, int *count);
int check_backup_files(const char *base_url, directory_entry_t **files, int *count);
int check_exposed_files(const char *base_url, directory_entry_t **files, int *count);
int spider_website(const char *base_url, char ***urls, int *count);
size_t write_callback(void *contents, size_t size, size_t nmemb, http_response_t *response);
int make_http_request(const char *url, const char *method, const char *headers, const char *data, http_response_t *response);

#endif