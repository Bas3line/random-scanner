#ifndef KERNEL_SCANNER_H
#define KERNEL_SCANNER_H

#include "../core/scanner.h"
#include <sys/utsname.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <linux/limits.h>

#define MAX_KERNEL_MODULES 2048
#define MAX_SYSCALLS 512
#define MAX_PROCESSES 4096
#define MAX_MEMORY_REGIONS 1024
#define MAX_FILE_DESCRIPTORS 65536

typedef struct {
    char module_name[64];
    unsigned long base_address;
    unsigned long size;
    int ref_count;
    char state[16];
    char file_path[PATH_MAX];
    unsigned char hash[32];
    int suspicious_flags;
    char dependencies[512];
} kernel_module_info_t;

typedef struct {
    int syscall_number;
    unsigned long handler_address;
    char symbol_name[128];
    int is_hooked;
    unsigned long original_address;
    char hooking_module[64];
    int call_frequency;
} syscall_info_t;

typedef struct {
    pid_t pid;
    pid_t ppid;
    char comm[64];
    char exe_path[PATH_MAX];
    unsigned long vm_size;
    unsigned long vm_rss;
    int num_threads;
    int hidden_from_ps;
    int suspicious_behavior;
    char network_connections[1024];
    char open_files[2048];
} process_info_t;

typedef struct {
    unsigned long start_address;
    unsigned long end_address;
    char permissions[8];
    unsigned long offset;
    char device[16];
    unsigned long inode;
    char pathname[PATH_MAX];
    int is_executable;
    int is_writable;
    int suspicious_flags;
} memory_region_t;

typedef struct {
    char device[32];
    char mount_point[PATH_MAX];
    char filesystem[32];
    char options[256];
    int is_suspicious;
    int is_hidden;
    int is_readonly;
    time_t mount_time;
} mount_info_t;

typedef struct {
    int total_modules;
    int suspicious_modules;
    int hidden_modules;
    kernel_module_info_t modules[MAX_KERNEL_MODULES];

    int total_syscalls;
    int hooked_syscalls;
    syscall_info_t syscalls[MAX_SYSCALLS];

    int total_processes;
    int hidden_processes;
    int suspicious_processes;
    process_info_t processes[MAX_PROCESSES];

    int total_memory_regions;
    int suspicious_regions;
    memory_region_t memory_regions[MAX_MEMORY_REGIONS];

    int total_mounts;
    int suspicious_mounts;
    mount_info_t mounts[64];

    char kernel_version[128];
    char detected_threats[4096];
    char integrity_issues[2048];
    char security_recommendations[2048];
    int overall_threat_level;

    time_t scan_timestamp;
} kernel_scan_result_t;

typedef struct {
    char threat_name[128];
    char description[512];
    char indicators[1024];
    int severity_level;
    char mitigation[512];
} threat_signature_t;

int perform_kernel_security_scan(kernel_scan_result_t *result);
int scan_kernel_modules(kernel_scan_result_t *result);
int scan_system_call_table(kernel_scan_result_t *result);
int scan_running_processes(kernel_scan_result_t *result);
int scan_memory_mappings(kernel_scan_result_t *result);
int scan_file_system_mounts(kernel_scan_result_t *result);
int check_kernel_integrity(kernel_scan_result_t *result);

int detect_rootkits(kernel_scan_result_t *result);
int detect_kernel_exploits(kernel_scan_result_t *result);
int detect_privilege_escalation(kernel_scan_result_t *result);
int detect_code_injection(kernel_scan_result_t *result);
int detect_memory_corruption(kernel_scan_result_t *result);

int analyze_kernel_symbols(kernel_scan_result_t *result);
int analyze_proc_filesystem(kernel_scan_result_t *result);
int analyze_sysfs_entries(kernel_scan_result_t *result);
int analyze_security_modules(kernel_scan_result_t *result);

int load_threat_signatures(void);
int compare_with_known_threats(const char *data, char *threat_name);
int calculate_file_hash(const char *filepath, unsigned char *hash);
int check_file_integrity(const char *filepath, const char *expected_hash);
int is_process_hidden(pid_t pid);
int get_process_network_connections(pid_t pid, char *connections);

void print_kernel_scan_summary(kernel_scan_result_t *result);
void generate_detailed_report(kernel_scan_result_t *result, const char *output_file);
void print_threat_analysis(kernel_scan_result_t *result);

#endif