#ifndef REPORTING_H
#define REPORTING_H

#include "../core/scanner.h"
#include "../core/vulnerability_scanner.h"
#include "../core/ssl_analyzer.h"
#include "../network/network.h"
#include "../core/evasion.h"
#include <time.h>
#include <json-c/json.h>

typedef struct network_map network_map_t;

#define MAX_REPORT_SECTIONS 32
#define MAX_CHARTS 16
#define MAX_METRICS 64
#define MAX_RECOMMENDATIONS 128

typedef enum {
    REPORT_FORMAT_HTML = 1,
    REPORT_FORMAT_PDF = 2,
    REPORT_FORMAT_XML = 3,
    REPORT_FORMAT_JSON = 4,
    REPORT_FORMAT_CSV = 5,
    REPORT_FORMAT_MARKDOWN = 6,
    REPORT_FORMAT_TEXT = 7
} report_format_t;

typedef enum {
    REPORT_TYPE_EXECUTIVE_SUMMARY = 1,
    REPORT_TYPE_TECHNICAL_DETAILED = 2,
    REPORT_TYPE_VULNERABILITY_ASSESSMENT = 3,
    REPORT_TYPE_NETWORK_DISCOVERY = 4,
    REPORT_TYPE_SSL_ANALYSIS = 5,
    REPORT_TYPE_COMPLIANCE = 6,
    REPORT_TYPE_PENETRATION_TEST = 7,
    REPORT_TYPE_RISK_ASSESSMENT = 8
} report_type_t;

typedef enum {
    CHART_TYPE_BAR = 1,
    CHART_TYPE_PIE = 2,
    CHART_TYPE_LINE = 3,
    CHART_TYPE_SCATTER = 4,
    CHART_TYPE_HISTOGRAM = 5,
    CHART_TYPE_HEATMAP = 6
} chart_type_t;

typedef enum {
    METRIC_TYPE_COUNT = 1,
    METRIC_TYPE_PERCENTAGE = 2,
    METRIC_TYPE_SCORE = 3,
    METRIC_TYPE_DURATION = 4,
    METRIC_TYPE_SIZE = 5
} metric_type_t;

typedef struct {
    char name[128];
    char value[64];
    char unit[16];
    metric_type_t type;
    char description[256];
    int critical;
} report_metric_t;

typedef struct {
    char title[256];
    chart_type_t type;
    char data_source[128];
    char labels[512];
    char values[1024];
    char colors[256];
    int width;
    int height;
} report_chart_t;

typedef struct {
    char title[256];
    char content[8192];
    char subsections[16][2048];
    int subsection_count;
    report_chart_t charts[MAX_CHARTS];
    int chart_count;
    report_metric_t metrics[MAX_METRICS];
    int metric_count;
    int severity_level;
} report_section_t;

typedef struct {
    char recommendation[512];
    char category[64];
    int priority;
    char effort_level[16];
    char impact_level[16];
    char timeline[32];
    char responsible_party[64];
    char cost_estimate[32];
} recommendation_t;

typedef struct {
    char report_title[256];
    char client_name[128];
    char target_systems[512];
    char scan_methodology[1024];
    time_t report_date;
    time_t scan_start_date;
    time_t scan_end_date;
    char author[128];
    char version[16];

    report_type_t report_type;
    report_format_t output_format;

    char executive_summary[4096];
    char key_findings[2048];
    char risk_rating[32];
    double overall_risk_score;

    report_section_t sections[MAX_REPORT_SECTIONS];
    int section_count;

    recommendation_t recommendations[MAX_RECOMMENDATIONS];
    int recommendation_count;

    vulnerability_scan_result_t *vuln_results;
    ssl_scan_result_t *ssl_results;
    network_map_t *network_results;
    evasion_stats_t *evasion_results;

    char template_file[256];
    char output_file[256];
    char css_style[128];
    char logo_file[256];

    int include_charts;
    int include_raw_data;
    int include_appendix;
    int compliance_framework;
    char framework_name[64];

    char watermark[128];
    char classification_level[32];
    int page_numbers;
    int table_of_contents;
} comprehensive_report_t;

typedef struct {
    char template_name[128];
    char template_path[256];
    char css_file[256];
    char header_template[1024];
    char footer_template[1024];
    char section_template[2048];
    char chart_template[1024];
} report_template_t;

int init_reporting_system(void);
void cleanup_reporting_system(void);

int create_comprehensive_report(comprehensive_report_t *report);
int load_report_template(const char *template_name, report_template_t *template);
int generate_report_from_template(comprehensive_report_t *report, report_template_t *template);

int add_vulnerability_data(comprehensive_report_t *report, vulnerability_scan_result_t *vuln_results);
int add_ssl_analysis_data(comprehensive_report_t *report, ssl_scan_result_t *ssl_results);
int add_network_discovery_data(comprehensive_report_t *report, network_map_t *network_results);
int add_evasion_testing_data(comprehensive_report_t *report, evasion_stats_t *evasion_results);

int generate_executive_summary(comprehensive_report_t *report);
int generate_technical_findings(comprehensive_report_t *report);
int generate_risk_assessment(comprehensive_report_t *report);
int generate_comprehensive_remediation_plan(comprehensive_report_t *report);
int generate_compliance_section(comprehensive_report_t *report);

int create_vulnerability_charts(comprehensive_report_t *report);
int create_network_topology_chart(comprehensive_report_t *report);
int create_risk_heatmap(comprehensive_report_t *report);
int create_trend_analysis_chart(comprehensive_report_t *report);

int export_html_report(comprehensive_report_t *report);
int export_pdf_report(comprehensive_report_t *report);
int export_xml_report(comprehensive_report_t *report);
int export_json_report(comprehensive_report_t *report);
int export_csv_report(comprehensive_report_t *report);
int export_markdown_report(comprehensive_report_t *report);

int calculate_cvss_scores(vulnerability_scan_result_t *vuln_results);
int generate_risk_matrix(comprehensive_report_t *report);
int create_timeline_analysis(comprehensive_report_t *report);
int perform_trend_analysis(comprehensive_report_t *report);

int add_report_section(comprehensive_report_t *report, const char *title, const char *content);
int add_report_metric(report_section_t *section, const char *name, const char *value, metric_type_t type);
int add_report_chart(report_section_t *section, const char *title, chart_type_t type, const char *data);
int add_recommendation(comprehensive_report_t *report, const char *text, const char *category, int priority);

int apply_report_styling(comprehensive_report_t *report);
int embed_images_and_charts(comprehensive_report_t *report);
int generate_table_of_contents(comprehensive_report_t *report);
int add_page_headers_footers(comprehensive_report_t *report);

int validate_report_data(comprehensive_report_t *report);
int sanitize_report_content(comprehensive_report_t *report);
int encrypt_sensitive_data(comprehensive_report_t *report);
int apply_data_masking(comprehensive_report_t *report);

void print_report_summary(comprehensive_report_t *report);
void print_generation_statistics(comprehensive_report_t *report);

int create_dashboard_html(comprehensive_report_t *report);
int generate_interactive_charts(comprehensive_report_t *report);
int create_comparison_reports(comprehensive_report_t *reports[], int count);

char *format_timestamp(time_t timestamp, char *buffer, size_t size);
char *format_file_size(long bytes, char *buffer, size_t size);
char *escape_html_content(const char *input, char *output, size_t size);
char *escape_xml_content(const char *input, char *output, size_t size);

int merge_multiple_reports(comprehensive_report_t *reports[], int count, comprehensive_report_t *merged_report);
int create_summary_dashboard(comprehensive_report_t *reports[], int count);
int generate_trend_report(comprehensive_report_t *reports[], int count);

#endif