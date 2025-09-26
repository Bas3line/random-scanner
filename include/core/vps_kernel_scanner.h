#ifndef VPS_KERNEL_SCANNER_H
#define VPS_KERNEL_SCANNER_H

#include "../core/scanner.h"
#include "../core/kernel_scanner.h"
#include <sys/utsname.h>
#include <sys/vfs.h>
#include <linux/magic.h>

#define MAX_CONTAINERS 512
#define MAX_NAMESPACES 64
#define MAX_CGROUPS 128
#define MAX_VPS_THREATS 256
#define MAX_HYPERVISORS 16

typedef enum {
    VPS_TYPE_UNKNOWN = 0,
    VPS_TYPE_KVM = 1,
    VPS_TYPE_XEN = 2,
    VPS_TYPE_VMWARE = 3,
    VPS_TYPE_VIRTUALBOX = 4,
    VPS_TYPE_HYPER_V = 5,
    VPS_TYPE_LXC = 6,
    VPS_TYPE_DOCKER = 7,
    VPS_TYPE_OPENVZ = 8,
    VPS_TYPE_QEMU = 9
} vps_type_t;

typedef struct {
    char container_id[128];
    char name[256];
    char image[512];
    pid_t init_pid;
    char status[32];
    char runtime[64];
    unsigned long memory_limit;
    unsigned long memory_usage;
    int cpu_shares;
    char network_mode[64];
    char mount_points[2048];
    int privilege_escalation_risk;
    int suspicious_flags;
    time_t creation_time;
} container_info_t;

typedef struct {
    char namespace_type[16];
    ino_t inode;
    pid_t owner_pid;
    int process_count;
    char processes[1024];
    int isolation_breach_risk;
} namespace_info_t;

typedef struct {
    char cgroup_path[512];
    char controller[64];
    char hierarchy[256];
    unsigned long memory_limit;
    unsigned long memory_usage;
    int cpu_quota;
    int cpu_period;
    pid_t tasks[256];
    int task_count;
    int escape_risk;
} cgroup_info_t;

typedef struct {
    vps_type_t virtualization_type;
    char hypervisor_name[128];
    char hypervisor_version[64];
    int nested_virtualization;
    char cpu_flags[512];
    int hardware_acceleration;
    int security_features[16];
    char vm_id[128];
    char host_system[256];
} virtualization_info_t;

typedef struct {
    char threat_name[128];
    int severity;
    char description[512];
    char affected_component[256];
    char mitigation[512];
    time_t detection_time;
} vps_threat_t;

typedef struct {
    virtualization_info_t virt_info;

    int total_containers;
    int suspicious_containers;
    int privileged_containers;
    container_info_t containers[MAX_CONTAINERS];

    int total_namespaces;
    int isolated_namespaces;
    namespace_info_t namespaces[MAX_NAMESPACES];

    int total_cgroups;
    int misconfigured_cgroups;
    cgroup_info_t cgroups[MAX_CGROUPS];

    int total_threats;
    vps_threat_t threats[MAX_VPS_THREATS];

    char kernel_modules_analysis[4096];
    char container_escape_risks[2048];
    char privilege_escalation_vectors[2048];
    char network_security_issues[2048];
    char resource_limit_bypasses[2048];

    int overall_security_score;
    int container_isolation_score;
    int host_security_score;

    time_t scan_timestamp;
} vps_scan_result_t;

int perform_vps_kernel_scan(vps_scan_result_t *result);
int detect_virtualization_environment(virtualization_info_t *virt_info);
int scan_container_runtime(vps_scan_result_t *result);
int analyze_namespaces(vps_scan_result_t *result);
int analyze_cgroups(vps_scan_result_t *result);
int check_container_escape_vectors(vps_scan_result_t *result);
int analyze_shared_kernel_vulnerabilities(vps_scan_result_t *result);
int check_privilege_escalation_paths(vps_scan_result_t *result);
int analyze_network_isolation(vps_scan_result_t *result);
int check_resource_limit_bypasses(vps_scan_result_t *result);
int scan_hypervisor_interface(vps_scan_result_t *result);

int detect_docker_containers(vps_scan_result_t *result);
int detect_lxc_containers(vps_scan_result_t *result);
int detect_systemd_nspawn_containers(vps_scan_result_t *result);
int analyze_container_security(container_info_t *container);

int check_selinux_context_isolation(vps_scan_result_t *result);
int check_apparmor_profiles(vps_scan_result_t *result);
int analyze_seccomp_filters(vps_scan_result_t *result);
int check_capabilities_dropping(vps_scan_result_t *result);

int scan_shared_filesystems(vps_scan_result_t *result);
int analyze_proc_sys_access(vps_scan_result_t *result);
int check_dev_access_restrictions(vps_scan_result_t *result);
int analyze_ipc_namespace_isolation(vps_scan_result_t *result);

int detect_container_breakout_attempts(vps_scan_result_t *result);
int analyze_kernel_exploit_surface(vps_scan_result_t *result);
int check_side_channel_vulnerabilities(vps_scan_result_t *result);
int scan_memory_isolation_bypasses(vps_scan_result_t *result);

int calculate_vps_security_score(vps_scan_result_t *result);
void print_vps_scan_summary(vps_scan_result_t *result);
void generate_vps_security_report(vps_scan_result_t *result, const char *output_file);
void print_container_analysis(vps_scan_result_t *result);
void print_virtualization_details(virtualization_info_t *virt_info);

#endif