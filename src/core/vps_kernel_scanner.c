#include "../../include/core/vps_kernel_scanner.h"
#include "../../include/network/network.h"
#include <dirent.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include <linux/sched.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <errno.h>
#include <ctype.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>

static const char *container_runtimes[] = {
    "docker", "containerd", "cri-o", "podman", "runc", "lxc", "systemd-nspawn"
};

static const char *virtualization_indicators[] = {
    "kvm", "xen", "vmware", "virtualbox", "hyper-v", "qemu", "bochs", "parallels"
};

static const char *dangerous_capabilities[] = {
    "CAP_SYS_ADMIN", "CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_PTRACE",
    "CAP_DAC_OVERRIDE", "CAP_SETUID", "CAP_SETGID", "CAP_NET_ADMIN"
};

static const char *container_escape_vectors[] = {
    "/proc/sys", "/sys", "/dev", "/proc/kmsg", "/proc/kcore", "/proc/kallsyms",
    "/proc/modules", "/sys/kernel/debug", "/sys/fs/cgroup", "/run/docker.sock"
};

int perform_vps_kernel_scan(vps_scan_result_t *result) {
    memset(result, 0, sizeof(vps_scan_result_t));
    result->scan_timestamp = time(NULL);

    printf("[*] Starting comprehensive VPS kernel security scan...\n");

    detect_virtualization_environment(&result->virt_info);
    scan_container_runtime(result);
    analyze_namespaces(result);
    analyze_cgroups(result);
    check_container_escape_vectors(result);
    analyze_shared_kernel_vulnerabilities(result);
    check_privilege_escalation_paths(result);
    analyze_network_isolation(result);
    check_resource_limit_bypasses(result);
    scan_hypervisor_interface(result);

    check_selinux_context_isolation(result);
    check_apparmor_profiles(result);
    analyze_seccomp_filters(result);
    check_capabilities_dropping(result);

    scan_shared_filesystems(result);
    analyze_proc_sys_access(result);
    check_dev_access_restrictions(result);
    analyze_ipc_namespace_isolation(result);

    detect_container_breakout_attempts(result);
    analyze_kernel_exploit_surface(result);
    check_side_channel_vulnerabilities(result);
    scan_memory_isolation_bypasses(result);

    calculate_vps_security_score(result);

    printf("[*] VPS kernel security scan completed\n");
    return 0;
}

int detect_virtualization_environment(virtualization_info_t *virt_info) {
    memset(virt_info, 0, sizeof(virtualization_info_t));
    virt_info->virtualization_type = VPS_TYPE_UNKNOWN;

    FILE *cpuinfo = fopen("/proc/cpuinfo", "r");
    if (cpuinfo) {
        char line[512];
        while (fgets(line, sizeof(line), cpuinfo)) {
            if (strstr(line, "flags") || strstr(line, "Features")) {
                strcpy(virt_info->cpu_flags, line);
                if (strstr(line, "hypervisor")) {
                    virt_info->hardware_acceleration = 1;
                }
            }
            if (strstr(line, "model name") && strstr(line, "QEMU")) {
                virt_info->virtualization_type = VPS_TYPE_QEMU;
                strcpy(virt_info->hypervisor_name, "QEMU");
            }
        }
        fclose(cpuinfo);
    }

    char dmi_path[256];
    sprintf(dmi_path, "/sys/class/dmi/id/sys_vendor");
    FILE *dmi_file = fopen(dmi_path, "r");
    if (dmi_file) {
        char vendor[128];
        if (fgets(vendor, sizeof(vendor), dmi_file)) {
            if (strstr(vendor, "QEMU")) {
                virt_info->virtualization_type = VPS_TYPE_QEMU;
                strcpy(virt_info->hypervisor_name, "QEMU");
            } else if (strstr(vendor, "VMware")) {
                virt_info->virtualization_type = VPS_TYPE_VMWARE;
                strcpy(virt_info->hypervisor_name, "VMware");
            } else if (strstr(vendor, "VirtualBox")) {
                virt_info->virtualization_type = VPS_TYPE_VIRTUALBOX;
                strcpy(virt_info->hypervisor_name, "VirtualBox");
            } else if (strstr(vendor, "Microsoft")) {
                virt_info->virtualization_type = VPS_TYPE_HYPER_V;
                strcpy(virt_info->hypervisor_name, "Hyper-V");
            }
        }
        fclose(dmi_file);
    }

    struct stat container_stat;
    if (stat("/.dockerenv", &container_stat) == 0) {
        virt_info->virtualization_type = VPS_TYPE_DOCKER;
        strcpy(virt_info->hypervisor_name, "Docker");
    } else if (stat("/run/container_environment", &container_stat) == 0) {
        virt_info->virtualization_type = VPS_TYPE_LXC;
        strcpy(virt_info->hypervisor_name, "LXC");
    }

    FILE *version_file = fopen("/proc/version", "r");
    if (version_file) {
        char version_line[512];
        if (fgets(version_line, sizeof(version_line), version_file)) {
            if (strstr(version_line, "Microsoft")) {
                virt_info->virtualization_type = VPS_TYPE_HYPER_V;
                strcpy(virt_info->hypervisor_name, "WSL");
            } else if (strstr(version_line, "xen")) {
                virt_info->virtualization_type = VPS_TYPE_XEN;
                strcpy(virt_info->hypervisor_name, "Xen");
            }
        }
        fclose(version_file);
    }

    if (access("/proc/xen", F_OK) == 0) {
        virt_info->virtualization_type = VPS_TYPE_XEN;
        strcpy(virt_info->hypervisor_name, "Xen");
    }

    if (access("/sys/hypervisor/uuid", F_OK) == 0) {
        FILE *uuid_file = fopen("/sys/hypervisor/uuid", "r");
        if (uuid_file) {
            fgets(virt_info->vm_id, sizeof(virt_info->vm_id), uuid_file);
            fclose(uuid_file);
        }
    }

    printf("[*] Detected virtualization: %s\n", virt_info->hypervisor_name);
    return 0;
}

int scan_container_runtime(vps_scan_result_t *result) {
    result->total_containers = 0;
    result->suspicious_containers = 0;
    result->privileged_containers = 0;

    detect_docker_containers(result);
    detect_lxc_containers(result);
    detect_systemd_nspawn_containers(result);

    for (int i = 0; i < result->total_containers; i++) {
        analyze_container_security(&result->containers[i]);
        if (result->containers[i].suspicious_flags) {
            result->suspicious_containers++;
        }
        if (result->containers[i].privilege_escalation_risk) {
            result->privileged_containers++;
        }
    }

    printf("[*] Found %d containers (%d suspicious, %d privileged)\n",
           result->total_containers, result->suspicious_containers, result->privileged_containers);

    return 0;
}

int detect_docker_containers(vps_scan_result_t *result) {
    FILE *docker_ps = popen("docker ps -a --format='{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}|{{.CreatedAt}}' 2>/dev/null", "r");
    if (!docker_ps) {
        return -1;
    }

    char line[1024];
    while (fgets(line, sizeof(line), docker_ps) && result->total_containers < MAX_CONTAINERS) {
        container_info_t *container = &result->containers[result->total_containers];

        char *token = strtok(line, "|");
        if (token) strncpy(container->container_id, token, sizeof(container->container_id) - 1);

        token = strtok(NULL, "|");
        if (token) strncpy(container->name, token, sizeof(container->name) - 1);

        token = strtok(NULL, "|");
        if (token) strncpy(container->image, token, sizeof(container->image) - 1);

        token = strtok(NULL, "|");
        if (token) strncpy(container->status, token, sizeof(container->status) - 1);

        strcpy(container->runtime, "docker");
        container->suspicious_flags = 0;
        container->privilege_escalation_risk = 0;

        char inspect_cmd[512];
        snprintf(inspect_cmd, sizeof(inspect_cmd),
                "docker inspect %s --format='{{.HostConfig.Privileged}}|{{.HostConfig.PidMode}}|{{.HostConfig.UsernsMode}}' 2>/dev/null",
                container->container_id);

        FILE *inspect_pipe = popen(inspect_cmd, "r");
        if (inspect_pipe) {
            char inspect_line[256];
            if (fgets(inspect_line, sizeof(inspect_line), inspect_pipe)) {
                if (strstr(inspect_line, "true")) {
                    container->privilege_escalation_risk = 1;
                    container->suspicious_flags |= 0x01;
                }
                if (strstr(inspect_line, "host")) {
                    container->suspicious_flags |= 0x02;
                }
            }
            pclose(inspect_pipe);
        }

        result->total_containers++;
    }

    pclose(docker_ps);
    return 0;
}

int detect_lxc_containers(vps_scan_result_t *result) {
    FILE *lxc_ls = popen("lxc-ls -f 2>/dev/null", "r");
    if (!lxc_ls) {
        return -1;
    }

    char line[512];
    int header_skipped = 0;

    while (fgets(line, sizeof(line), lxc_ls) && result->total_containers < MAX_CONTAINERS) {
        if (!header_skipped) {
            header_skipped = 1;
            continue;
        }

        container_info_t *container = &result->containers[result->total_containers];

        char name[256], state[32], ipv4[64], ipv6[128], autostart[16], pid[16];
        if (sscanf(line, "%255s %31s %63s %127s %15s %15s",
                   name, state, ipv4, ipv6, autostart, pid) >= 2) {

            strncpy(container->name, name, sizeof(container->name) - 1);
            strncpy(container->status, state, sizeof(container->status) - 1);
            strcpy(container->runtime, "lxc");
            container->init_pid = atoi(pid);
            container->suspicious_flags = 0;

            char config_path[512];
            snprintf(config_path, sizeof(config_path), "/var/lib/lxc/%s/config", name);
            FILE *config_file = fopen(config_path, "r");
            if (config_file) {
                char config_line[256];
                while (fgets(config_line, sizeof(config_line), config_file)) {
                    if (strstr(config_line, "lxc.cgroup.devices.allow")) {
                        container->suspicious_flags |= 0x01;
                    }
                    if (strstr(config_line, "lxc.mount.entry") && strstr(config_line, "/proc")) {
                        container->suspicious_flags |= 0x02;
                    }
                    if (strstr(config_line, "lxc.cap.drop") == NULL) {
                        container->privilege_escalation_risk = 1;
                    }
                }
                fclose(config_file);
            }

            result->total_containers++;
        }
    }

    pclose(lxc_ls);
    return 0;
}

int detect_systemd_nspawn_containers(vps_scan_result_t *result) {
    FILE *machinectl = popen("machinectl list --no-legend 2>/dev/null", "r");
    if (!machinectl) {
        return -1;
    }

    char line[512];
    while (fgets(line, sizeof(line), machinectl) && result->total_containers < MAX_CONTAINERS) {
        container_info_t *container = &result->containers[result->total_containers];

        char name[256], class[64], service[128];
        if (sscanf(line, "%255s %63s %127s", name, class, service) >= 1) {
            strncpy(container->name, name, sizeof(container->name) - 1);
            strcpy(container->runtime, "systemd-nspawn");
            strcpy(container->status, "running");
            container->suspicious_flags = 0;

            if (strstr(service, "systemd-nspawn") && strstr(line, "--private-network") == NULL) {
                container->suspicious_flags |= 0x01;
            }

            result->total_containers++;
        }
    }

    pclose(machinectl);
    return 0;
}

int analyze_container_security(container_info_t *container) {
    char proc_path[256];
    snprintf(proc_path, sizeof(proc_path), "/proc/%d", container->init_pid);

    if (container->init_pid > 0 && access(proc_path, F_OK) == 0) {
        char status_path[512];
        snprintf(status_path, sizeof(status_path), "%s/status", proc_path);

        FILE *status_file = fopen(status_path, "r");
        if (status_file) {
            char line[256];
            while (fgets(line, sizeof(line), status_file)) {
                if (strstr(line, "CapEff:")) {
                    unsigned long caps;
                    if (sscanf(line, "CapEff: %lx", &caps) == 1) {
                        if (caps & 0x200000) {
                            container->privilege_escalation_risk = 1;
                            container->suspicious_flags |= 0x04;
                        }
                    }
                }
                if (strstr(line, "NSpid:")) {
                    char nspid[64];
                    if (sscanf(line, "NSpid: %63s", nspid) == 1) {
                        if (strcmp(nspid, "1") != 0) {
                            container->suspicious_flags |= 0x08;
                        }
                    }
                }
            }
            fclose(status_file);
        }

        char cgroup_path[512];
        snprintf(cgroup_path, sizeof(cgroup_path), "%s/cgroup", proc_path);
        FILE *cgroup_file = fopen(cgroup_path, "r");
        if (cgroup_file) {
            char cgroup_line[512];
            while (fgets(cgroup_line, sizeof(cgroup_line), cgroup_file)) {
                if (strstr(cgroup_line, "docker") || strstr(cgroup_line, "lxc")) {
                    if (strstr(cgroup_line, "/sys/fs/cgroup")) {
                        container->suspicious_flags |= 0x10;
                    }
                }
            }
            fclose(cgroup_file);
        }
    }

    return 0;
}

int analyze_namespaces(vps_scan_result_t *result) {
    result->total_namespaces = 0;
    result->isolated_namespaces = 0;

    const char *namespace_types[] = {"pid", "net", "mnt", "ipc", "uts", "user", "cgroup"};
    int ns_type_count = sizeof(namespace_types) / sizeof(namespace_types[0]);

    DIR *proc_dir = opendir("/proc");
    if (!proc_dir) {
        return -1;
    }

    struct dirent *entry;
    while ((entry = readdir(proc_dir)) != NULL) {
        if (!isdigit(entry->d_name[0])) continue;

        pid_t pid = atoi(entry->d_name);
        char ns_dir[256];
        snprintf(ns_dir, sizeof(ns_dir), "/proc/%d/ns", pid);

        DIR *ns_directory = opendir(ns_dir);
        if (!ns_directory) continue;

        struct dirent *ns_entry;
        while ((ns_entry = readdir(ns_directory)) != NULL && result->total_namespaces < MAX_NAMESPACES) {
            if (ns_entry->d_name[0] == '.') continue;

            for (int i = 0; i < ns_type_count; i++) {
                if (strcmp(ns_entry->d_name, namespace_types[i]) == 0) {
                    namespace_info_t *ns = &result->namespaces[result->total_namespaces];

                    strcpy(ns->namespace_type, ns_entry->d_name);
                    ns->owner_pid = pid;

                    char ns_link[512];
                    snprintf(ns_link, sizeof(ns_link), "%s/%s", ns_dir, ns_entry->d_name);

                    struct stat ns_stat;
                    if (stat(ns_link, &ns_stat) == 0) {
                        ns->inode = ns_stat.st_ino;
                    }

                    ns->isolation_breach_risk = 0;
                    if (strcmp(ns_entry->d_name, "pid") == 0 && pid == 1) {
                        ns->isolation_breach_risk = 1;
                    }

                    result->total_namespaces++;
                    break;
                }
            }
        }
        closedir(ns_directory);
    }
    closedir(proc_dir);

    return 0;
}

int analyze_cgroups(vps_scan_result_t *result) {
    result->total_cgroups = 0;
    result->misconfigured_cgroups = 0;

    FILE *cgroup_mounts = fopen("/proc/mounts", "r");
    if (!cgroup_mounts) {
        return -1;
    }

    char line[512];
    while (fgets(line, sizeof(line), cgroup_mounts) && result->total_cgroups < MAX_CGROUPS) {
        if (strstr(line, "cgroup")) {
            cgroup_info_t *cgroup = &result->cgroups[result->total_cgroups];

            char device[64], mount_point[256], filesystem[32], options[256];
            if (sscanf(line, "%63s %255s %31s %255s", device, mount_point, filesystem, options) == 4) {
                strncpy(cgroup->cgroup_path, mount_point, sizeof(cgroup->cgroup_path) - 1);
                strcpy(cgroup->controller, filesystem);

                if (strstr(options, "memory")) {
                    strcpy(cgroup->controller, "memory");
                } else if (strstr(options, "cpu")) {
                    strcpy(cgroup->controller, "cpu");
                } else if (strstr(options, "devices")) {
                    strcpy(cgroup->controller, "devices");
                }

                cgroup->escape_risk = 0;

                char limit_file[512];
                snprintf(limit_file, sizeof(limit_file), "%s/memory.limit_in_bytes", mount_point);
                FILE *limit = fopen(limit_file, "r");
                if (limit) {
                    fscanf(limit, "%lu", &cgroup->memory_limit);
                    fclose(limit);
                    if (cgroup->memory_limit == 0 || cgroup->memory_limit > (1UL << 62)) {
                        cgroup->escape_risk = 1;
                        result->misconfigured_cgroups++;
                    }
                }

                char tasks_file[512];
                snprintf(tasks_file, sizeof(tasks_file), "%s/tasks", mount_point);
                FILE *tasks = fopen(tasks_file, "r");
                if (tasks) {
                    cgroup->task_count = 0;
                    pid_t task_pid;
                    while (fscanf(tasks, "%d", &task_pid) == 1 && cgroup->task_count < 256) {
                        cgroup->tasks[cgroup->task_count++] = task_pid;
                    }
                    fclose(tasks);
                }

                result->total_cgroups++;
            }
        }
    }

    fclose(cgroup_mounts);
    return 0;
}

int check_container_escape_vectors(vps_scan_result_t *result) {
    strcpy(result->container_escape_risks, "");

    int escape_vectors = sizeof(container_escape_vectors) / sizeof(container_escape_vectors[0]);

    for (int i = 0; i < escape_vectors; i++) {
        struct stat path_stat;
        if (stat(container_escape_vectors[i], &path_stat) == 0) {
            if (path_stat.st_mode & S_IWOTH) {
                char risk[256];
                snprintf(risk, sizeof(risk), "World-writable escape vector: %s;", container_escape_vectors[i]);
                strcat(result->container_escape_risks, risk);
            }

            if (strcmp(container_escape_vectors[i], "/run/docker.sock") == 0) {
                char risk[256];
                snprintf(risk, sizeof(risk), "Docker socket accessible: %s;", container_escape_vectors[i]);
                strcat(result->container_escape_risks, risk);
            }
        }
    }

    FILE *mounts = fopen("/proc/mounts", "r");
    if (mounts) {
        char line[512];
        while (fgets(line, sizeof(line), mounts)) {
            if (strstr(line, "/proc") && strstr(line, "rw")) {
                if (strstr(line, "/proc/sys") || strstr(line, "/proc/sysrq-trigger")) {
                    strcat(result->container_escape_risks, "Dangerous proc mount detected;");
                }
            }
            if (strstr(line, "/dev") && strstr(line, "rw") && !strstr(line, "nodev")) {
                strcat(result->container_escape_risks, "Unrestricted /dev access;");
            }
        }
        fclose(mounts);
    }

    return 0;
}

int analyze_shared_kernel_vulnerabilities(vps_scan_result_t *result) {
    strcpy(result->kernel_modules_analysis, "");

    FILE *modules = fopen("/proc/modules", "r");
    if (modules) {
        char line[512];
        while (fgets(line, sizeof(line), modules)) {
            char module_name[64];
            if (sscanf(line, "%63s", module_name) == 1) {
                const char *dangerous_modules[] = {
                    "overlay", "aufs", "device-mapper", "netfilter", "bridge"
                };
                int dangerous_count = sizeof(dangerous_modules) / sizeof(dangerous_modules[0]);

                for (int i = 0; i < dangerous_count; i++) {
                    if (strstr(module_name, dangerous_modules[i])) {
                        char analysis[256];
                        snprintf(analysis, sizeof(analysis), "High-risk shared module: %s;", module_name);
                        strcat(result->kernel_modules_analysis, analysis);
                        break;
                    }
                }
            }
        }
        fclose(modules);
    }

    FILE *version = fopen("/proc/version", "r");
    if (version) {
        char version_line[512];
        if (fgets(version_line, sizeof(version_line), version)) {
            if (strstr(version_line, "Ubuntu") || strstr(version_line, "Debian")) {
                if (!strstr(version_line, "hardened") && !strstr(version_line, "grsec")) {
                    strcat(result->kernel_modules_analysis, "Non-hardened kernel detected;");
                }
            }
        }
        fclose(version);
    }

    return 0;
}

int check_privilege_escalation_paths(vps_scan_result_t *result) {
    strcpy(result->privilege_escalation_vectors, "");

    FILE *suid_files = popen("find /usr/bin /bin /sbin -perm -4000 2>/dev/null", "r");
    if (suid_files) {
        char path[512];
        int suid_count = 0;
        while (fgets(path, sizeof(path), suid_files) && suid_count < 20) {
            suid_count++;
            path[strcspn(path, "\n")] = 0;

            struct stat file_stat;
            if (stat(path, &file_stat) == 0) {
                if (file_stat.st_uid == 0 && (file_stat.st_mode & S_ISUID)) {
                    char vector[256];
                    snprintf(vector, sizeof(vector), "SUID binary: %s;", path);
                    strcat(result->privilege_escalation_vectors, vector);
                }
            }
        }
        pclose(suid_files);
    }

    for (int i = 0; i < result->total_containers; i++) {
        if (result->containers[i].privilege_escalation_risk) {
            char vector[256];
            snprintf(vector, sizeof(vector), "Privileged container: %s;", result->containers[i].name);
            strcat(result->privilege_escalation_vectors, vector);
        }
    }

    FILE *sudo_config = popen("sudo -l 2>/dev/null", "r");
    if (sudo_config) {
        char line[256];
        while (fgets(line, sizeof(line), sudo_config)) {
            if (strstr(line, "NOPASSWD") || strstr(line, "ALL")) {
                strcat(result->privilege_escalation_vectors, "Sudo misconfiguration detected;");
                break;
            }
        }
        pclose(sudo_config);
    }

    return 0;
}

int analyze_network_isolation(vps_scan_result_t *result) {
    strcpy(result->network_security_issues, "");

    FILE *netstat = popen("netstat -tuln 2>/dev/null", "r");
    if (netstat) {
        char line[256];
        int header_skipped = 0;
        while (fgets(line, sizeof(line), netstat)) {
            if (!header_skipped) {
                header_skipped = 1;
                continue;
            }

            if (strstr(line, "0.0.0.0:") || strstr(line, ":::")) {
                if (strstr(line, ":22 ") || strstr(line, ":2375 ") || strstr(line, ":2376 ")) {
                    char issue[256];
                    snprintf(issue, sizeof(issue), "Exposed service: %.100s;", line);
                    strcat(result->network_security_issues, issue);
                }
            }
        }
        pclose(netstat);
    }

    FILE *iptables = popen("iptables -L -n 2>/dev/null", "r");
    if (iptables) {
        char line[256];
        int rule_count = 0;
        while (fgets(line, sizeof(line), iptables)) {
            if (strstr(line, "ACCEPT") || strstr(line, "ALLOW")) {
                rule_count++;
            }
        }
        if (rule_count == 0) {
            strcat(result->network_security_issues, "No firewall rules detected;");
        }
        pclose(iptables);
    }

    for (int i = 0; i < result->total_containers; i++) {
        if (strstr(result->containers[i].network_mode, "host")) {
            char issue[256];
            snprintf(issue, sizeof(issue), "Host network mode: %s;", result->containers[i].name);
            strcat(result->network_security_issues, issue);
        }
    }

    return 0;
}

int check_resource_limit_bypasses(vps_scan_result_t *result) {
    strcpy(result->resource_limit_bypasses, "");

    FILE *limits = fopen("/proc/sys/fs/file-max", "r");
    if (limits) {
        unsigned long file_max;
        if (fscanf(limits, "%lu", &file_max) == 1) {
            if (file_max > 1000000) {
                strcat(result->resource_limit_bypasses, "Very high file descriptor limit;");
            }
        }
        fclose(limits);
    }

    FILE *overcommit = fopen("/proc/sys/vm/overcommit_memory", "r");
    if (overcommit) {
        int overcommit_setting;
        if (fscanf(overcommit, "%d", &overcommit_setting) == 1) {
            if (overcommit_setting == 1) {
                strcat(result->resource_limit_bypasses, "Memory overcommit enabled;");
            }
        }
        fclose(overcommit);
    }

    for (int i = 0; i < result->total_cgroups; i++) {
        if (result->cgroups[i].memory_limit == 0 || result->cgroups[i].memory_limit > (1UL << 60)) {
            char bypass[256];
            snprintf(bypass, sizeof(bypass), "Unlimited memory cgroup: %s;", result->cgroups[i].cgroup_path);
            strcat(result->resource_limit_bypasses, bypass);
        }
    }

    return 0;
}

int scan_hypervisor_interface(vps_scan_result_t *result) {
    if (result->virt_info.virtualization_type == VPS_TYPE_UNKNOWN) {
        return 0;
    }

    if (access("/dev/mem", R_OK) == 0) {
        vps_threat_t *threat = &result->threats[result->total_threats++];
        strcpy(threat->threat_name, "Physical Memory Access");
        threat->severity = 4;
        strcpy(threat->description, "Direct access to physical memory detected");
        strcpy(threat->affected_component, "/dev/mem");
        strcpy(threat->mitigation, "Restrict /dev/mem access");
        threat->detection_time = time(NULL);
    }

    if (access("/sys/firmware/efi/efivars", W_OK) == 0) {
        vps_threat_t *threat = &result->threats[result->total_threats++];
        strcpy(threat->threat_name, "EFI Variables Access");
        threat->severity = 3;
        strcpy(threat->description, "Write access to EFI variables");
        strcpy(threat->affected_component, "/sys/firmware/efi/efivars");
        strcpy(threat->mitigation, "Remove write permissions");
        threat->detection_time = time(NULL);
    }

    FILE *vmware_tools = popen("ps aux | grep vmtoolsd 2>/dev/null", "r");
    if (vmware_tools) {
        char line[256];
        if (fgets(line, sizeof(line), vmware_tools)) {
            if (strstr(line, "vmtoolsd") && !strstr(line, "grep")) {
                printf("[*] VMware Tools detected\n");
            }
        }
        pclose(vmware_tools);
    }

    return 0;
}

int check_selinux_context_isolation(vps_scan_result_t *result) {
    FILE *selinux_status = fopen("/sys/fs/selinux/enforce", "r");
    if (!selinux_status) {
        vps_threat_t *threat = &result->threats[result->total_threats++];
        strcpy(threat->threat_name, "SELinux Disabled");
        threat->severity = 2;
        strcpy(threat->description, "SELinux mandatory access control is not active");
        strcpy(threat->affected_component, "SELinux");
        strcpy(threat->mitigation, "Enable and configure SELinux");
        threat->detection_time = time(NULL);
        return -1;
    }

    int enforce_mode;
    if (fscanf(selinux_status, "%d", &enforce_mode) == 1) {
        if (enforce_mode == 0) {
            vps_threat_t *threat = &result->threats[result->total_threats++];
            strcpy(threat->threat_name, "SELinux Permissive");
            threat->severity = 2;
            strcpy(threat->description, "SELinux is in permissive mode");
            strcpy(threat->affected_component, "SELinux");
            strcpy(threat->mitigation, "Set SELinux to enforcing mode");
            threat->detection_time = time(NULL);
        }
    }
    fclose(selinux_status);

    return 0;
}

int check_apparmor_profiles(vps_scan_result_t *result) {
    FILE *apparmor_status = popen("aa-status 2>/dev/null", "r");
    if (!apparmor_status) {
        vps_threat_t *threat = &result->threats[result->total_threats++];
        strcpy(threat->threat_name, "AppArmor Not Available");
        threat->severity = 2;
        strcpy(threat->description, "AppArmor mandatory access control not available");
        strcpy(threat->affected_component, "AppArmor");
        strcpy(threat->mitigation, "Install and configure AppArmor");
        threat->detection_time = time(NULL);
        return -1;
    }

    char line[256];
    int profiles_loaded = 0;
    while (fgets(line, sizeof(line), apparmor_status)) {
        if (strstr(line, "profiles are loaded")) {
            sscanf(line, "%d", &profiles_loaded);
            break;
        }
    }

    if (profiles_loaded == 0) {
        vps_threat_t *threat = &result->threats[result->total_threats++];
        strcpy(threat->threat_name, "No AppArmor Profiles");
        threat->severity = 2;
        strcpy(threat->description, "No AppArmor profiles are loaded");
        strcpy(threat->affected_component, "AppArmor");
        strcpy(threat->mitigation, "Load appropriate AppArmor profiles");
        threat->detection_time = time(NULL);
    }

    pclose(apparmor_status);
    return 0;
}

int analyze_seccomp_filters(vps_scan_result_t *result) {
    for (int i = 0; i < result->total_containers; i++) {
        if (result->containers[i].init_pid > 0) {
            char status_path[256];
            snprintf(status_path, sizeof(status_path), "/proc/%d/status", result->containers[i].init_pid);

            FILE *status_file = fopen(status_path, "r");
            if (status_file) {
                char line[256];
                int seccomp_enabled = 0;
                while (fgets(line, sizeof(line), status_file)) {
                    if (strstr(line, "Seccomp:")) {
                        int seccomp_mode;
                        if (sscanf(line, "Seccomp: %d", &seccomp_mode) == 1) {
                            if (seccomp_mode == 0) {
                                vps_threat_t *threat = &result->threats[result->total_threats++];
                                strcpy(threat->threat_name, "No Seccomp Filter");
                                threat->severity = 2;
                                snprintf(threat->description, sizeof(threat->description),
                                        "Container %s has no seccomp filter", result->containers[i].name);
                                strcpy(threat->affected_component, result->containers[i].name);
                                strcpy(threat->mitigation, "Enable seccomp filtering");
                                threat->detection_time = time(NULL);
                            } else {
                                seccomp_enabled = 1;
                            }
                        }
                        break;
                    }
                }
                fclose(status_file);
            }
        }
    }

    return 0;
}

int check_capabilities_dropping(vps_scan_result_t *result) {
    for (int i = 0; i < result->total_containers; i++) {
        if (result->containers[i].init_pid > 0) {
            char status_path[256];
            snprintf(status_path, sizeof(status_path), "/proc/%d/status", result->containers[i].init_pid);

            FILE *status_file = fopen(status_path, "r");
            if (status_file) {
                char line[256];
                while (fgets(line, sizeof(line), status_file)) {
                    if (strstr(line, "CapEff:")) {
                        unsigned long caps_effective;
                        if (sscanf(line, "CapEff: %lx", &caps_effective) == 1) {
                            if (caps_effective & 0x200000) {
                                vps_threat_t *threat = &result->threats[result->total_threats++];
                                strcpy(threat->threat_name, "Excessive Capabilities");
                                threat->severity = 3;
                                snprintf(threat->description, sizeof(threat->description),
                                        "Container %s has CAP_SYS_ADMIN", result->containers[i].name);
                                strcpy(threat->affected_component, result->containers[i].name);
                                strcpy(threat->mitigation, "Drop unnecessary capabilities");
                                threat->detection_time = time(NULL);
                            }
                        }
                        break;
                    }
                }
                fclose(status_file);
            }
        }
    }

    return 0;
}

int scan_shared_filesystems(vps_scan_result_t *result) {
    FILE *mounts = fopen("/proc/mounts", "r");
    if (!mounts) {
        return -1;
    }

    char line[512];
    while (fgets(line, sizeof(line), mounts)) {
        if (strstr(line, "tmpfs") && strstr(line, "/dev/shm")) {
            if (strstr(line, "noexec") == NULL) {
                vps_threat_t *threat = &result->threats[result->total_threats++];
                strcpy(threat->threat_name, "Executable Shared Memory");
                threat->severity = 2;
                strcpy(threat->description, "/dev/shm mounted without noexec");
                strcpy(threat->affected_component, "/dev/shm");
                strcpy(threat->mitigation, "Mount with noexec option");
                threat->detection_time = time(NULL);
            }
        }

        if (strstr(line, "overlay") && strstr(line, "upperdir")) {
            char *upperdir = strstr(line, "upperdir=");
            if (upperdir) {
                char path[256];
                sscanf(upperdir, "upperdir=%255s", path);
                char *comma = strchr(path, ',');
                if (comma) *comma = '\0';

                struct stat path_stat;
                if (stat(path, &path_stat) == 0) {
                    if (path_stat.st_mode & S_IWOTH) {
                        vps_threat_t *threat = &result->threats[result->total_threats++];
                        strcpy(threat->threat_name, "Writable Overlay");
                        threat->severity = 2;
                        strcpy(threat->description, "Overlay upperdir is world-writable");
                        strcpy(threat->affected_component, path);
                        strcpy(threat->mitigation, "Restrict write permissions");
                        threat->detection_time = time(NULL);
                    }
                }
            }
        }
    }

    fclose(mounts);
    return 0;
}

int analyze_proc_sys_access(vps_scan_result_t *result) {
    const char *sensitive_proc_paths[] = {
        "/proc/sys/kernel/core_pattern",
        "/proc/sys/kernel/modprobe",
        "/proc/sys/vm/overcommit_memory",
        "/proc/sys/net/ipv4/ip_forward"
    };

    int path_count = sizeof(sensitive_proc_paths) / sizeof(sensitive_proc_paths[0]);

    for (int i = 0; i < path_count; i++) {
        struct stat path_stat;
        if (stat(sensitive_proc_paths[i], &path_stat) == 0) {
            if (path_stat.st_mode & S_IWOTH) {
                vps_threat_t *threat = &result->threats[result->total_threats++];
                strcpy(threat->threat_name, "Writable Proc Entry");
                threat->severity = 3;
                snprintf(threat->description, sizeof(threat->description),
                        "Sensitive proc entry is writable: %s", sensitive_proc_paths[i]);
                strcpy(threat->affected_component, sensitive_proc_paths[i]);
                strcpy(threat->mitigation, "Restrict write access");
                threat->detection_time = time(NULL);
            }
        }
    }

    return 0;
}

int check_dev_access_restrictions(vps_scan_result_t *result) {
    const char *dangerous_devices[] = {
        "/dev/kmem", "/dev/mem", "/dev/port", "/dev/nvram"
    };

    int device_count = sizeof(dangerous_devices) / sizeof(dangerous_devices[0]);

    for (int i = 0; i < device_count; i++) {
        if (access(dangerous_devices[i], R_OK) == 0) {
            vps_threat_t *threat = &result->threats[result->total_threats++];
            strcpy(threat->threat_name, "Dangerous Device Access");
            threat->severity = 4;
            snprintf(threat->description, sizeof(threat->description),
                    "Access to dangerous device: %s", dangerous_devices[i]);
            strcpy(threat->affected_component, dangerous_devices[i]);
            strcpy(threat->mitigation, "Restrict device access");
            threat->detection_time = time(NULL);
        }
    }

    return 0;
}

int analyze_ipc_namespace_isolation(vps_scan_result_t *result) {
    FILE *ipcs = popen("ipcs -m -s -q 2>/dev/null", "r");
    if (!ipcs) {
        return -1;
    }

    char line[256];
    int shared_memory_segments = 0;
    while (fgets(line, sizeof(line), ipcs)) {
        if (strstr(line, "0x")) {
            shared_memory_segments++;
        }
    }

    if (shared_memory_segments > 10) {
        vps_threat_t *threat = &result->threats[result->total_threats++];
        strcpy(threat->threat_name, "Excessive IPC Objects");
        threat->severity = 1;
        snprintf(threat->description, sizeof(threat->description),
                "High number of IPC objects: %d", shared_memory_segments);
        strcpy(threat->affected_component, "IPC");
        strcpy(threat->mitigation, "Review IPC usage");
        threat->detection_time = time(NULL);
    }

    pclose(ipcs);
    return 0;
}

int detect_container_breakout_attempts(vps_scan_result_t *result) {
    FILE *dmesg = popen("dmesg | tail -50", "r");
    if (!dmesg) {
        return -1;
    }

    char line[256];
    while (fgets(line, sizeof(line), dmesg)) {
        if (strstr(line, "segfault") && (strstr(line, "runc") || strstr(line, "docker"))) {
            vps_threat_t *threat = &result->threats[result->total_threats++];
            strcpy(threat->threat_name, "Container Runtime Segfault");
            threat->severity = 3;
            strcpy(threat->description, "Container runtime crashed");
            strcpy(threat->affected_component, "Container Runtime");
            strcpy(threat->mitigation, "Investigate crash cause");
            threat->detection_time = time(NULL);
        }

        if (strstr(line, "audit") && strstr(line, "denied")) {
            vps_threat_t *threat = &result->threats[result->total_threats++];
            strcpy(threat->threat_name, "Security Policy Violation");
            threat->severity = 2;
            strcpy(threat->description, "Security policy denied operation");
            strcpy(threat->affected_component, "Security Module");
            strcpy(threat->mitigation, "Review security policies");
            threat->detection_time = time(NULL);
        }
    }

    pclose(dmesg);
    return 0;
}

int analyze_kernel_exploit_surface(vps_scan_result_t *result) {
    FILE *kallsyms = fopen("/proc/kallsyms", "r");
    if (!kallsyms) {
        return -1;
    }

    char line[256];
    int exposed_symbols = 0;
    while (fgets(line, sizeof(line), kallsyms)) {
        if (strstr(line, " T ") || strstr(line, " t ")) {
            exposed_symbols++;
        }
    }

    if (exposed_symbols > 50000) {
        vps_threat_t *threat = &result->threats[result->total_threats++];
        strcpy(threat->threat_name, "Large Kernel Attack Surface");
        threat->severity = 2;
        snprintf(threat->description, sizeof(threat->description),
                "Many kernel symbols exposed: %d", exposed_symbols);
        strcpy(threat->affected_component, "Kernel");
        strcpy(threat->mitigation, "Use kernel symbol hiding");
        threat->detection_time = time(NULL);
    }

    fclose(kallsyms);
    return 0;
}

int check_side_channel_vulnerabilities(vps_scan_result_t *result) {
    FILE *cpuinfo = fopen("/proc/cpuinfo", "r");
    if (!cpuinfo) {
        return -1;
    }

    char line[512];
    int spectre_mitigation = 0;
    int meltdown_mitigation = 0;

    while (fgets(line, sizeof(line), cpuinfo)) {
        if (strstr(line, "flags") && strstr(line, "ibrs")) {
            spectre_mitigation = 1;
        }
        if (strstr(line, "flags") && strstr(line, "ibpb")) {
            meltdown_mitigation = 1;
        }
    }

    if (!spectre_mitigation) {
        vps_threat_t *threat = &result->threats[result->total_threats++];
        strcpy(threat->threat_name, "Spectre Vulnerability");
        threat->severity = 3;
        strcpy(threat->description, "CPU lacks Spectre mitigations");
        strcpy(threat->affected_component, "CPU");
        strcpy(threat->mitigation, "Enable CPU mitigations");
        threat->detection_time = time(NULL);
    }

    if (!meltdown_mitigation) {
        vps_threat_t *threat = &result->threats[result->total_threats++];
        strcpy(threat->threat_name, "Meltdown Vulnerability");
        threat->severity = 3;
        strcpy(threat->description, "CPU lacks Meltdown mitigations");
        strcpy(threat->affected_component, "CPU");
        strcpy(threat->mitigation, "Enable CPU mitigations");
        threat->detection_time = time(NULL);
    }

    fclose(cpuinfo);
    return 0;
}

int scan_memory_isolation_bypasses(vps_scan_result_t *result) {
    FILE *maps = fopen("/proc/self/maps", "r");
    if (!maps) {
        return -1;
    }

    char line[512];
    int executable_stack = 0;
    int rwx_pages = 0;

    while (fgets(line, sizeof(line), maps)) {
        if (strstr(line, "rwxp")) {
            rwx_pages++;
        }
        if (strstr(line, "[stack]") && strstr(line, "rwx")) {
            executable_stack = 1;
        }
    }

    if (executable_stack) {
        vps_threat_t *threat = &result->threats[result->total_threats++];
        strcpy(threat->threat_name, "Executable Stack");
        threat->severity = 2;
        strcpy(threat->description, "Process has executable stack");
        strcpy(threat->affected_component, "Memory Management");
        strcpy(threat->mitigation, "Disable executable stack");
        threat->detection_time = time(NULL);
    }

    if (rwx_pages > 5) {
        vps_threat_t *threat = &result->threats[result->total_threats++];
        strcpy(threat->threat_name, "Excessive RWX Pages");
        threat->severity = 2;
        snprintf(threat->description, sizeof(threat->description),
                "Many RWX memory pages: %d", rwx_pages);
        strcpy(threat->affected_component, "Memory Management");
        strcpy(threat->mitigation, "Review memory usage");
        threat->detection_time = time(NULL);
    }

    fclose(maps);
    return 0;
}

int calculate_vps_security_score(vps_scan_result_t *result) {
    int base_score = 100;

    base_score -= result->suspicious_containers * 10;
    base_score -= result->privileged_containers * 15;
    base_score -= result->misconfigured_cgroups * 5;

    for (int i = 0; i < result->total_threats; i++) {
        base_score -= result->threats[i].severity * 5;
    }

    if (strlen(result->container_escape_risks) > 0) {
        base_score -= 20;
    }

    if (strlen(result->privilege_escalation_vectors) > 0) {
        base_score -= 15;
    }

    if (strlen(result->network_security_issues) > 0) {
        base_score -= 10;
    }

    result->overall_security_score = (base_score < 0) ? 0 : base_score;
    result->container_isolation_score = 100 - (result->suspicious_containers * 20);
    result->host_security_score = 100 - (result->total_threats * 10);

    return result->overall_security_score;
}

void print_vps_scan_summary(vps_scan_result_t *result) {
    printf("\n=== VPS Kernel Security Scan Summary ===\n");
    printf("Scan Time: %s", ctime(&result->scan_timestamp));
    printf("Virtualization: %s\n", result->virt_info.hypervisor_name);
    printf("Overall Security Score: %d/100\n", result->overall_security_score);
    printf("Container Isolation Score: %d/100\n", result->container_isolation_score);
    printf("Host Security Score: %d/100\n\n", result->host_security_score);

    printf("Containers: %d (Suspicious: %d, Privileged: %d)\n",
           result->total_containers, result->suspicious_containers, result->privileged_containers);

    printf("Namespaces: %d, CGroups: %d (Misconfigured: %d)\n",
           result->total_namespaces, result->total_cgroups, result->misconfigured_cgroups);

    printf("Security Threats: %d\n", result->total_threats);

    if (result->total_threats > 0) {
        printf("\nThreat Summary:\n");
        for (int i = 0; i < result->total_threats && i < 10; i++) {
            printf("  [%d] %s: %s\n", result->threats[i].severity,
                   result->threats[i].threat_name, result->threats[i].description);
        }
    }

    if (strlen(result->container_escape_risks) > 0) {
        printf("\nContainer Escape Risks:\n%s\n", result->container_escape_risks);
    }

    if (strlen(result->privilege_escalation_vectors) > 0) {
        printf("Privilege Escalation Vectors:\n%s\n", result->privilege_escalation_vectors);
    }
}

void generate_vps_security_report(vps_scan_result_t *result, const char *output_file) {
    FILE *report = fopen(output_file, "w");
    if (!report) return;

    fprintf(report, "VPS KERNEL SECURITY SCAN REPORT\n");
    fprintf(report, "================================\n\n");
    fprintf(report, "Scan Timestamp: %s", ctime(&result->scan_timestamp));
    fprintf(report, "Virtualization: %s %s\n", result->virt_info.hypervisor_name, result->virt_info.hypervisor_version);
    fprintf(report, "VM ID: %s\n", result->virt_info.vm_id);
    fprintf(report, "Security Score: %d/100\n\n", result->overall_security_score);

    fprintf(report, "CONTAINER ANALYSIS:\n");
    for (int i = 0; i < result->total_containers; i++) {
        container_info_t *container = &result->containers[i];
        fprintf(report, "  Container: %s\n", container->name);
        fprintf(report, "    Runtime: %s\n", container->runtime);
        fprintf(report, "    Status: %s\n", container->status);
        fprintf(report, "    Suspicious Flags: 0x%x\n", container->suspicious_flags);
        fprintf(report, "    Escalation Risk: %d\n\n", container->privilege_escalation_risk);
    }

    fprintf(report, "SECURITY THREATS (%d total):\n", result->total_threats);
    for (int i = 0; i < result->total_threats; i++) {
        vps_threat_t *threat = &result->threats[i];
        fprintf(report, "  [SEVERITY %d] %s\n", threat->severity, threat->threat_name);
        fprintf(report, "    Description: %s\n", threat->description);
        fprintf(report, "    Component: %s\n", threat->affected_component);
        fprintf(report, "    Mitigation: %s\n", threat->mitigation);
        fprintf(report, "    Detected: %s\n", ctime(&threat->detection_time));
    }

    fprintf(report, "\nESCAPE RISKS:\n%s\n", result->container_escape_risks);
    fprintf(report, "ESCALATION VECTORS:\n%s\n", result->privilege_escalation_vectors);
    fprintf(report, "NETWORK ISSUES:\n%s\n", result->network_security_issues);
    fprintf(report, "RESOURCE BYPASSES:\n%s\n", result->resource_limit_bypasses);

    fclose(report);
    printf("[*] VPS security report saved to: %s\n", output_file);
}

void print_container_analysis(vps_scan_result_t *result) {
    printf("\n=== Container Analysis ===\n");

    for (int i = 0; i < result->total_containers; i++) {
        container_info_t *container = &result->containers[i];
        printf("\nContainer: %s\n", container->name);
        printf("  ID: %s\n", container->container_id);
        printf("  Runtime: %s\n", container->runtime);
        printf("  Image: %s\n", container->image);
        printf("  Status: %s\n", container->status);
        printf("  PID: %d\n", container->init_pid);

        if (container->suspicious_flags) {
            printf("  Security Issues:\n");
            if (container->suspicious_flags & 0x01) printf("    - Privileged mode\n");
            if (container->suspicious_flags & 0x02) printf("    - Host namespace access\n");
            if (container->suspicious_flags & 0x04) printf("    - Excessive capabilities\n");
            if (container->suspicious_flags & 0x08) printf("    - Namespace isolation bypass\n");
            if (container->suspicious_flags & 0x10) printf("    - CGroup access\n");
        }

        if (container->privilege_escalation_risk) {
            printf("  [WARNING] High privilege escalation risk!\n");
        }
    }
}

void print_virtualization_details(virtualization_info_t *virt_info) {
    printf("\n=== Virtualization Details ===\n");
    printf("Type: %d\n", virt_info->virtualization_type);
    printf("Hypervisor: %s %s\n", virt_info->hypervisor_name, virt_info->hypervisor_version);
    printf("VM ID: %s\n", virt_info->vm_id);
    printf("Hardware Acceleration: %s\n", virt_info->hardware_acceleration ? "Yes" : "No");
    printf("Nested Virtualization: %s\n", virt_info->nested_virtualization ? "Yes" : "No");
    printf("Host System: %s\n", virt_info->host_system);

    if (strlen(virt_info->cpu_flags) > 0) {
        printf("CPU Features: %.100s...\n", virt_info->cpu_flags);
    }
}