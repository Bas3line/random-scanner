#ifndef REPORT_H
#define REPORT_H

#include "../core/scanner.h"
#include <time.h>

typedef enum {
    REPORT_FORMAT_TEXT = 0,
    REPORT_FORMAT_JSON = 1,
    REPORT_FORMAT_XML = 2,
    REPORT_FORMAT_CSV = 3,
    REPORT_FORMAT_HTML = 4
} report_format_t;

typedef struct {
    report_format_t format;
    int include_closed_ports;
    int include_banners;
    int verbose_level;
    int color_output;
} report_config_t;

int init_report_system(report_config_t *config);
int generate_scan_report(scan_report_t *scan_data, const char *output_file);
int generate_json_report(scan_report_t *scan_data, const char *output_file);
int generate_xml_report(scan_report_t *scan_data, const char *output_file);
int generate_csv_report(scan_report_t *scan_data, const char *output_file);
int generate_html_report(scan_report_t *scan_data, const char *output_file);
int generate_text_report(scan_report_t *scan_data, const char *output_file);
void print_scan_summary(scan_report_t *scan_data);

#endif