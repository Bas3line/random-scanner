#include "../../include/report/report.h"

static report_config_t current_config = {0};

int init_report_system(report_config_t *config) {
    memcpy(&current_config, config, sizeof(report_config_t));
    return 0;
}

int generate_scan_report(scan_report_t *scan_data, const char *output_file) {
    if (!scan_data || !output_file) return -1;

    switch (current_config.format) {
        case REPORT_FORMAT_JSON:
            return generate_json_report(scan_data, output_file);
        case REPORT_FORMAT_XML:
            return generate_xml_report(scan_data, output_file);
        case REPORT_FORMAT_CSV:
            return generate_csv_report(scan_data, output_file);
        case REPORT_FORMAT_HTML:
            return generate_html_report(scan_data, output_file);
        default:
            return generate_text_report(scan_data, output_file);
    }
}

int generate_json_report(scan_report_t *scan_data, const char *output_file) {
    FILE *fp = fopen(output_file, "w");
    if (!fp) return -1;

    time_t now = time(NULL);
    char timestamp[64];
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S UTC", gmtime(&now));

    fprintf(fp, "{\n");
    fprintf(fp, "  \"scan_metadata\": {\n");
    fprintf(fp, "    \"scanner\": \"VulnScan v2.1.337\",\n");
    fprintf(fp, "    \"timestamp\": \"%s\",\n", timestamp);
    fprintf(fp, "    \"target\": \"%s\",\n", scan_data->target_ip);
    fprintf(fp, "    \"scan_duration\": %.2f,\n", scan_data->scan_time);
    fprintf(fp, "    \"total_ports_scanned\": %d,\n", scan_data->total_ports_scanned);
    fprintf(fp, "    \"open_ports\": %d,\n", scan_data->open_ports);
    fprintf(fp, "    \"vulnerabilities_found\": %d\n", scan_data->vuln_count);
    fprintf(fp, "  },\n");

    fprintf(fp, "  \"host_info\": {\n");
    fprintf(fp, "    \"ip_address\": \"%s\",\n", scan_data->target_ip);
    fprintf(fp, "    \"cloud_provider\": \"%s\",\n", scan_data->cloud_provider[0] ? scan_data->cloud_provider : "Unknown");
    fprintf(fp, "    \"cloud_services\": \"%s\"\n", scan_data->cloud_services);
    fprintf(fp, "  },\n");

    fprintf(fp, "  \"open_ports\": [\n");
    for (int i = 0; i < scan_data->open_ports; i++) {
        port_result_t *port = &scan_data->port_results[i];
        fprintf(fp, "    {\n");
        fprintf(fp, "      \"port\": %d,\n", port->port);
        fprintf(fp, "      \"protocol\": \"tcp\",\n");
        fprintf(fp, "      \"state\": \"open\",\n");
        fprintf(fp, "      \"service\": \"%s\",\n", port->service);
        fprintf(fp, "      \"version\": \"%s\",\n", port->version);
        fprintf(fp, "      \"response_time\": %.2f,\n", port->response_time);
        fprintf(fp, "      \"ssl_enabled\": %s,\n", port->ssl_enabled ? "true" : "false");
        fprintf(fp, "      \"banner\": \"%s\"\n", port->banner);
        fprintf(fp, "    }%s\n", i < scan_data->open_ports - 1 ? "," : "");
    }
    fprintf(fp, "  ],\n");

    fprintf(fp, "  \"vulnerabilities\": [\n");
    for (int i = 0; i < scan_data->vuln_count; i++) {
        vulnerability_t *vuln = &scan_data->vulnerabilities[i];
        fprintf(fp, "    {\n");
        fprintf(fp, "      \"cve_id\": \"%s\",\n", vuln->cve_id);
        fprintf(fp, "      \"title\": \"%s\",\n", vuln->title);
        fprintf(fp, "      \"description\": \"%s\",\n", vuln->description);
        fprintf(fp, "      \"severity\": %d,\n", vuln->severity);
        fprintf(fp, "      \"cvss_score\": %.1f,\n", vuln->score);
        fprintf(fp, "      \"service\": \"%s\",\n", vuln->service);
        fprintf(fp, "      \"exploit_url\": \"%s\"\n", vuln->exploit_url);
        fprintf(fp, "    }%s\n", i < scan_data->vuln_count - 1 ? "," : "");
    }
    fprintf(fp, "  ],\n");

    fprintf(fp, "  \"scan_statistics\": {\n");
    fprintf(fp, "    \"total_hosts\": 1,\n");
    fprintf(fp, "    \"hosts_up\": 1,\n");
    fprintf(fp, "    \"ports_scanned\": %d,\n", scan_data->total_ports_scanned);
    fprintf(fp, "    \"ports_open\": %d,\n", scan_data->open_ports);
    fprintf(fp, "    \"ports_closed\": %d,\n", scan_data->closed_ports);
    fprintf(fp, "    \"ports_filtered\": %d,\n", scan_data->filtered_ports);
    fprintf(fp, "    \"scan_time_seconds\": %.2f\n", scan_data->scan_time);
    fprintf(fp, "  }\n");
    fprintf(fp, "}\n");

    fclose(fp);
    return 0;
}

int generate_xml_report(scan_report_t *scan_data, const char *output_file) {
    FILE *fp = fopen(output_file, "w");
    if (!fp) return -1;

    time_t now = time(NULL);
    char timestamp[64];
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S UTC", gmtime(&now));

    fprintf(fp, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    fprintf(fp, "<vulnscan_report>\n");
    fprintf(fp, "  <scan_metadata>\n");
    fprintf(fp, "    <scanner>VulnScan v2.1.337</scanner>\n");
    fprintf(fp, "    <timestamp>%s</timestamp>\n", timestamp);
    fprintf(fp, "    <target>%s</target>\n", scan_data->target_ip);
    fprintf(fp, "    <scan_duration>%.2f</scan_duration>\n", scan_data->scan_time);
    fprintf(fp, "    <total_ports_scanned>%d</total_ports_scanned>\n", scan_data->total_ports_scanned);
    fprintf(fp, "    <open_ports>%d</open_ports>\n", scan_data->open_ports);
    fprintf(fp, "    <vulnerabilities_found>%d</vulnerabilities_found>\n", scan_data->vuln_count);
    fprintf(fp, "  </scan_metadata>\n");

    fprintf(fp, "  <host_info>\n");
    fprintf(fp, "    <ip_address>%s</ip_address>\n", scan_data->target_ip);
    fprintf(fp, "    <cloud_provider>%s</cloud_provider>\n", scan_data->cloud_provider[0] ? scan_data->cloud_provider : "Unknown");
    fprintf(fp, "    <cloud_services>%s</cloud_services>\n", scan_data->cloud_services);
    fprintf(fp, "  </host_info>\n");

    fprintf(fp, "  <open_ports>\n");
    for (int i = 0; i < scan_data->open_ports; i++) {
        port_result_t *port = &scan_data->port_results[i];
        fprintf(fp, "    <port>\n");
        fprintf(fp, "      <number>%d</number>\n", port->port);
        fprintf(fp, "      <protocol>tcp</protocol>\n");
        fprintf(fp, "      <state>open</state>\n");
        fprintf(fp, "      <service>%s</service>\n", port->service);
        fprintf(fp, "      <version>%s</version>\n", port->version);
        fprintf(fp, "      <response_time>%.2f</response_time>\n", port->response_time);
        fprintf(fp, "      <ssl_enabled>%s</ssl_enabled>\n", port->ssl_enabled ? "true" : "false");
        fprintf(fp, "      <banner><![CDATA[%s]]></banner>\n", port->banner);
        fprintf(fp, "    </port>\n");
    }
    fprintf(fp, "  </open_ports>\n");

    fprintf(fp, "  <vulnerabilities>\n");
    for (int i = 0; i < scan_data->vuln_count; i++) {
        vulnerability_t *vuln = &scan_data->vulnerabilities[i];
        fprintf(fp, "    <vulnerability>\n");
        fprintf(fp, "      <cve_id>%s</cve_id>\n", vuln->cve_id);
        fprintf(fp, "      <title><![CDATA[%s]]></title>\n", vuln->title);
        fprintf(fp, "      <description><![CDATA[%s]]></description>\n", vuln->description);
        fprintf(fp, "      <severity>%d</severity>\n", vuln->severity);
        fprintf(fp, "      <cvss_score>%.1f</cvss_score>\n", vuln->score);
        fprintf(fp, "      <service>%s</service>\n", vuln->service);
        fprintf(fp, "      <exploit_url>%s</exploit_url>\n", vuln->exploit_url);
        fprintf(fp, "    </vulnerability>\n");
    }
    fprintf(fp, "  </vulnerabilities>\n");

    fprintf(fp, "</vulnscan_report>\n");

    fclose(fp);
    return 0;
}

int generate_csv_report(scan_report_t *scan_data, const char *output_file) {
    FILE *fp = fopen(output_file, "w");
    if (!fp) return -1;

    fprintf(fp, "Target,Port,Protocol,State,Service,Version,Response_Time,SSL_Enabled,Vulnerabilities\n");

    for (int i = 0; i < scan_data->open_ports; i++) {
        port_result_t *port = &scan_data->port_results[i];
        char vulns[1024] = "";

        for (int j = 0; j < scan_data->vuln_count; j++) {
            if (strlen(vulns) > 0) strcat(vulns, ";");
            strcat(vulns, scan_data->vulnerabilities[j].cve_id);
        }

        fprintf(fp, "%s,%d,tcp,open,%s,%s,%.2f,%s,\"%s\"\n",
            scan_data->target_ip,
            port->port,
            port->service,
            port->version,
            port->response_time,
            port->ssl_enabled ? "Yes" : "No",
            vulns);
    }

    fclose(fp);
    return 0;
}

int generate_html_report(scan_report_t *scan_data, const char *output_file) {
    FILE *fp = fopen(output_file, "w");
    if (!fp) return -1;

    time_t now = time(NULL);
    char timestamp[64];
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S UTC", gmtime(&now));

    fprintf(fp, "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    fprintf(fp, "<meta charset=\"UTF-8\">\n");
    fprintf(fp, "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n");
    fprintf(fp, "<title>VulnScan Report - %s</title>\n", scan_data->target_ip);
    fprintf(fp, "<style>\n");
    fprintf(fp, "body{font-family:Arial,sans-serif;margin:20px;background:#0f0f23;color:#cccccc}\n");
    fprintf(fp, ".header{background:#1e1e3f;padding:20px;border-radius:8px;margin-bottom:20px}\n");
    fprintf(fp, ".critical{color:#ff6b6b}.high{color:#ffa500}.medium{color:#ffeb3b}.low{color:#4caf50}\n");
    fprintf(fp, "table{width:100%%;border-collapse:collapse;margin:20px 0;background:#1a1a2e}\n");
    fprintf(fp, "th,td{padding:12px;text-align:left;border-bottom:1px solid #16213e}\n");
    fprintf(fp, "th{background:#0f3460;color:#ffffff}\n");
    fprintf(fp, ".port{background:#1a1a2e;padding:15px;margin:10px 0;border-radius:6px}\n");
    fprintf(fp, ".vuln{background:#2d1b1b;padding:15px;margin:10px 0;border-radius:6px;border-left:4px solid #ff6b6b}\n");
    fprintf(fp, "</style>\n</head>\n<body>\n");

    fprintf(fp, "<div class=\"header\">\n");
    fprintf(fp, "<h1>🔥 VulnScan Security Assessment Report</h1>\n");
    fprintf(fp, "<p><strong>Target:</strong> %s</p>\n", scan_data->target_ip);
    fprintf(fp, "<p><strong>Scan Date:</strong> %s</p>\n", timestamp);
    fprintf(fp, "<p><strong>Scan Duration:</strong> %.2f seconds</p>\n", scan_data->scan_time);
    fprintf(fp, "</div>\n");

    fprintf(fp, "<h2>📊 Scan Summary</h2>\n");
    fprintf(fp, "<table>\n");
    fprintf(fp, "<tr><th>Metric</th><th>Value</th></tr>\n");
    fprintf(fp, "<tr><td>Total Ports Scanned</td><td>%d</td></tr>\n", scan_data->total_ports_scanned);
    fprintf(fp, "<tr><td>Open Ports</td><td>%d</td></tr>\n", scan_data->open_ports);
    fprintf(fp, "<tr><td>Vulnerabilities Found</td><td>%d</td></tr>\n", scan_data->vuln_count);
    fprintf(fp, "<tr><td>Cloud Provider</td><td>%s</td></tr>\n", scan_data->cloud_provider[0] ? scan_data->cloud_provider : "Unknown");
    fprintf(fp, "</table>\n");

    fprintf(fp, "<h2>🚪 Open Ports</h2>\n");
    for (int i = 0; i < scan_data->open_ports; i++) {
        port_result_t *port = &scan_data->port_results[i];
        fprintf(fp, "<div class=\"port\">\n");
        fprintf(fp, "<h3>Port %d/tcp - %s</h3>\n", port->port, port->service);
        fprintf(fp, "<p><strong>Version:</strong> %s</p>\n", port->version);
        fprintf(fp, "<p><strong>Response Time:</strong> %.2fms</p>\n", port->response_time);
        fprintf(fp, "<p><strong>SSL Enabled:</strong> %s</p>\n", port->ssl_enabled ? "Yes" : "No");
        if (strlen(port->banner) > 0) {
            fprintf(fp, "<p><strong>Banner:</strong><br><code>%s</code></p>\n", port->banner);
        }
        fprintf(fp, "</div>\n");
    }

    fprintf(fp, "<h2>🚨 Vulnerabilities</h2>\n");
    for (int i = 0; i < scan_data->vuln_count; i++) {
        vulnerability_t *vuln = &scan_data->vulnerabilities[i];
        char *severity_class = "low";
        if (vuln->severity == SEVERITY_CRITICAL) severity_class = "critical";
        else if (vuln->severity == SEVERITY_HIGH) severity_class = "high";
        else if (vuln->severity == SEVERITY_MEDIUM) severity_class = "medium";

        fprintf(fp, "<div class=\"vuln\">\n");
        fprintf(fp, "<h3 class=\"%s\">%s - %s</h3>\n", severity_class, vuln->cve_id, vuln->title);
        fprintf(fp, "<p><strong>CVSS Score:</strong> <span class=\"%s\">%.1f</span></p>\n", severity_class, vuln->score);
        fprintf(fp, "<p><strong>Service:</strong> %s</p>\n", vuln->service);
        fprintf(fp, "<p><strong>Description:</strong> %s</p>\n", vuln->description);
        if (strlen(vuln->exploit_url) > 0) {
            fprintf(fp, "<p><strong>Reference:</strong> <a href=\"%s\" target=\"_blank\">%s</a></p>\n", vuln->exploit_url, vuln->exploit_url);
        }
        fprintf(fp, "</div>\n");
    }

    fprintf(fp, "<div class=\"header\" style=\"margin-top:40px;text-align:center\">\n");
    fprintf(fp, "<p>Generated by VulnScan v2.1.337 - Elite Security Assessment Tool</p>\n");
    fprintf(fp, "<p>🔥 FOR AUTHORIZED TESTING ONLY 🔥</p>\n");
    fprintf(fp, "</div>\n");

    fprintf(fp, "</body>\n</html>\n");

    fclose(fp);
    return 0;
}

int generate_text_report(scan_report_t *scan_data, const char *output_file) {
    FILE *fp = fopen(output_file, "w");
    if (!fp) return -1;

    time_t now = time(NULL);
    char timestamp[64];
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S UTC", gmtime(&now));

    fprintf(fp, "\n");
    fprintf(fp, "██╗   ██╗██╗   ██╗██╗     ███╗   ██╗███████╗ ██████╗ █████╗ ███╗   ██╗\n");
    fprintf(fp, "██║   ██║██║   ██║██║     ████╗  ██║██╔════╝██╔════╝██╔══██╗████╗  ████║\n");
    fprintf(fp, "██║   ██║██║   ██║██║     ██╔██╗ ██║███████╗██║     ███████║██╔██╗ ████║\n");
    fprintf(fp, "╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║╚════██║██║     ██╔══██║██║╚██╗╚██║\n");
    fprintf(fp, " ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║███████║╚██████╗██║  ██║██║ ╚██╗██║\n");
    fprintf(fp, "  ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚═══╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝\n");
    fprintf(fp, "\n");
    fprintf(fp, "                    VULNERABILITY SCAN REPORT\n");
    fprintf(fp, "                     v2.1.337 Elite Edition\n");
    fprintf(fp, "\n");
    fprintf(fp, "================================================================================\n");
    fprintf(fp, "SCAN INFORMATION\n");
    fprintf(fp, "================================================================================\n");
    fprintf(fp, "Target:                 %s\n", scan_data->target_ip);
    fprintf(fp, "Scan Date:              %s\n", timestamp);
    fprintf(fp, "Scan Duration:          %.2f seconds\n", scan_data->scan_time);
    fprintf(fp, "Total Ports Scanned:    %d\n", scan_data->total_ports_scanned);
    fprintf(fp, "Open Ports Found:       %d\n", scan_data->open_ports);
    fprintf(fp, "Vulnerabilities Found:  %d\n", scan_data->vuln_count);
    fprintf(fp, "Cloud Provider:         %s\n", scan_data->cloud_provider[0] ? scan_data->cloud_provider : "Unknown");
    fprintf(fp, "\n");

    fprintf(fp, "================================================================================\n");
    fprintf(fp, "OPEN PORTS AND SERVICES\n");
    fprintf(fp, "================================================================================\n");
    for (int i = 0; i < scan_data->open_ports; i++) {
        port_result_t *port = &scan_data->port_results[i];
        fprintf(fp, "Port %d/tcp\n", port->port);
        fprintf(fp, "  Service:       %s\n", port->service);
        fprintf(fp, "  Version:       %s\n", port->version);
        fprintf(fp, "  Response Time: %.2fms\n", port->response_time);
        fprintf(fp, "  SSL Enabled:   %s\n", port->ssl_enabled ? "Yes" : "No");
        if (strlen(port->banner) > 0) {
            fprintf(fp, "  Banner:        %s\n", port->banner);
        }
        fprintf(fp, "\n");
    }

    fprintf(fp, "================================================================================\n");
    fprintf(fp, "VULNERABILITY ASSESSMENT\n");
    fprintf(fp, "================================================================================\n");
    for (int i = 0; i < scan_data->vuln_count; i++) {
        vulnerability_t *vuln = &scan_data->vulnerabilities[i];
        char *severity_text = "LOW";
        if (vuln->severity == SEVERITY_CRITICAL) severity_text = "CRITICAL";
        else if (vuln->severity == SEVERITY_HIGH) severity_text = "HIGH";
        else if (vuln->severity == SEVERITY_MEDIUM) severity_text = "MEDIUM";

        fprintf(fp, "[%s] %s - %s\n", severity_text, vuln->cve_id, vuln->title);
        fprintf(fp, "  CVSS Score:    %.1f\n", vuln->score);
        fprintf(fp, "  Affected:      %s\n", vuln->service);
        fprintf(fp, "  Description:   %s\n", vuln->description);
        if (strlen(vuln->exploit_url) > 0) {
            fprintf(fp, "  Reference:     %s\n", vuln->exploit_url);
        }
        fprintf(fp, "\n");
    }

    fprintf(fp, "================================================================================\n");
    fprintf(fp, "SCAN STATISTICS\n");
    fprintf(fp, "================================================================================\n");
    fprintf(fp, "Total Hosts:        1\n");
    fprintf(fp, "Hosts Up:           1\n");
    fprintf(fp, "Ports Scanned:      %d\n", scan_data->total_ports_scanned);
    fprintf(fp, "Ports Open:         %d\n", scan_data->open_ports);
    fprintf(fp, "Ports Closed:       %d\n", scan_data->closed_ports);
    fprintf(fp, "Ports Filtered:     %d\n", scan_data->filtered_ports);
    fprintf(fp, "Scan Time:          %.2f seconds\n", scan_data->scan_time);
    fprintf(fp, "\n");

    fprintf(fp, "================================================================================\n");
    fprintf(fp, "SECURITY RECOMMENDATIONS\n");
    fprintf(fp, "================================================================================\n");
    if (scan_data->vuln_count > 0) {
        fprintf(fp, "- Address %d critical security vulnerabilities immediately\n", scan_data->vuln_count);
        fprintf(fp, "- Implement network segmentation and access controls\n");
        fprintf(fp, "- Regular security assessments and penetration testing\n");
        fprintf(fp, "- Keep all services updated with latest security patches\n");
        fprintf(fp, "- Deploy Web Application Firewall (WAF) for web services\n");
        fprintf(fp, "- Implement SSL/TLS encryption for all sensitive services\n");
    } else {
        fprintf(fp, "- No critical vulnerabilities detected in this scan\n");
        fprintf(fp, "- Continue regular security monitoring and assessments\n");
        fprintf(fp, "- Maintain current security patch levels\n");
    }
    fprintf(fp, "\n");

    fprintf(fp, "================================================================================\n");
    fprintf(fp, "Generated by VulnScan v2.1.337 - Elite Security Assessment Framework\n");
    fprintf(fp, "FOR AUTHORIZED TESTING ONLY - Use responsibly and legally\n");
    fprintf(fp, "================================================================================\n");

    fclose(fp);
    return 0;
}

void print_scan_summary(scan_report_t *scan_data) {
    printf("\n");
    printf("🔥 SCAN COMPLETE 🔥\n");
    printf("Target: %s\n", scan_data->target_ip);
    printf("Duration: %.2f seconds\n", scan_data->scan_time);
    printf("Open Ports: %d\n", scan_data->open_ports);
    printf("Vulnerabilities: %d\n", scan_data->vuln_count);
    if (scan_data->cloud_provider[0]) {
        printf("Cloud Provider: %s\n", scan_data->cloud_provider);
    }
    printf("\n");
}