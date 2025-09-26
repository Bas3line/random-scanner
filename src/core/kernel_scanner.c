#include "../../include/core/kernel_scanner.h"
#include "../../include/network/network.h"
#include <dirent.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <errno.h>
#include <ctype.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static threat_signature_t threat_signatures[1024];
static int signature_count = 0;

static const char *known_rootkit_patterns[] = {
    "adore", "knark", "lrk", "rkit", "rial", "cb", "itf", "mokes", "rtkit", "ark",
    "backdoor", "trojan", "malware", "keylog", "stealth", "hide", "invisible", "ghost",
    "phantom", "shadow", "dark", "black", "evil", "bad", "virus", "worm", "exploit"
};

static const char *suspicious_syscalls[] = {
    "ptrace", "kill", "tkill", "tgkill", "delete_module", "init_module", "finit_module",
    "kexec_load", "kexec_file_load", "reboot", "swapon", "swapoff", "mount", "umount2",
    "pivot_root", "chroot", "setuid", "setgid", "setresuid", "setresgid", "capset"
};

static const char *critical_system_files[] = {
    "/boot/vmlinuz", "/boot/System.map", "/proc/kallsyms", "/proc/modules",
    "/sys/module", "/dev/kmem", "/dev/mem", "/proc/kcore", "/etc/passwd",
    "/etc/shadow", "/etc/sudoers", "/etc/hosts", "/etc/crontab"
};

int perform_kernel_security_scan(kernel_scan_result_t *result) {
    memset(result, 0, sizeof(kernel_scan_result_t));
    result->scan_timestamp = time(NULL);

    printf("[*] Starting comprehensive kernel security scan...\n");

    struct utsname kernel_info;
    if (uname(&kernel_info) == 0) {
        snprintf(result->kernel_version, sizeof(result->kernel_version),
                "%s %s %s", kernel_info.sysname, kernel_info.release, kernel_info.version);
    }

    load_threat_signatures();

    scan_kernel_modules(result);
    scan_system_call_table(result);
    scan_running_processes(result);
    scan_memory_mappings(result);
    scan_file_system_mounts(result);
    check_kernel_integrity(result);

    detect_rootkits(result);
    detect_kernel_exploits(result);
    detect_privilege_escalation(result);
    detect_code_injection(result);
    detect_memory_corruption(result);

    analyze_kernel_symbols(result);
    analyze_proc_filesystem(result);
    analyze_sysfs_entries(result);
    analyze_security_modules(result);

    if (result->suspicious_modules > 0 || result->hooked_syscalls > 0 ||
        result->hidden_processes > 0 || result->suspicious_regions > 0) {
        result->overall_threat_level = 3;
        strcat(result->detected_threats, "Multiple security threats detected;");
    } else if (result->suspicious_processes > 0 || result->suspicious_mounts > 0) {
        result->overall_threat_level = 2;
        strcat(result->detected_threats, "Moderate security concerns found;");
    } else {
        result->overall_threat_level = 1;
        strcat(result->detected_threats, "System appears clean;");
    }

    printf("[*] Kernel security scan completed\n");
    return 0;
}

int scan_kernel_modules(kernel_scan_result_t *result) {
    FILE *modules_file = fopen("/proc/modules", "r");
    if (!modules_file) {
        return -1;
    }

    char line[1024];
    result->total_modules = 0;
    result->suspicious_modules = 0;
    result->hidden_modules = 0;

    while (fgets(line, sizeof(line), modules_file) && result->total_modules < MAX_KERNEL_MODULES) {
        kernel_module_info_t *module = &result->modules[result->total_modules];

        sscanf(line, "%63s %lu %d %511s %15s %lx",
               module->module_name, &module->size, &module->ref_count,
               module->dependencies, module->state, &module->base_address);

        snprintf(module->file_path, sizeof(module->file_path), "/sys/module/%s", module->module_name);

        module->suspicious_flags = 0;

        for (int i = 0; i < (int)(sizeof(known_rootkit_patterns) / sizeof(known_rootkit_patterns[0])); i++) {
            if (strstr(module->module_name, known_rootkit_patterns[i])) {
                module->suspicious_flags |= 0x01;
                result->suspicious_modules++;
                char threat[256];
                snprintf(threat, sizeof(threat), "Suspicious module: %s;", module->module_name);
                strcat(result->detected_threats, threat);
                break;
            }
        }

        if (module->base_address == 0) {
            module->suspicious_flags |= 0x02;
            result->hidden_modules++;
        }

        if (strcmp(module->state, "Live") != 0 && strcmp(module->state, "Loading") != 0) {
            module->suspicious_flags |= 0x04;
        }

        calculate_file_hash(module->file_path, module->hash);

        result->total_modules++;
    }

    fclose(modules_file);
    return 0;
}

int scan_system_call_table(kernel_scan_result_t *result) {
    FILE *kallsyms = fopen("/proc/kallsyms", "r");
    if (!kallsyms) {
        return -1;
    }

    char line[512];
    result->total_syscalls = 0;
    result->hooked_syscalls = 0;

    while (fgets(line, sizeof(line), kallsyms) && result->total_syscalls < MAX_SYSCALLS) {
        unsigned long address;
        char type, symbol[128];

        if (sscanf(line, "%lx %c %127s", &address, &type, symbol) == 3) {
            if (strncmp(symbol, "sys_", 4) == 0 || strncmp(symbol, "__x64_sys_", 10) == 0) {
                syscall_info_t *syscall = &result->syscalls[result->total_syscalls];

                syscall->handler_address = address;
                strncpy(syscall->symbol_name, symbol, sizeof(syscall->symbol_name) - 1);
                syscall->is_hooked = 0;

                for (int i = 0; i < (int)(sizeof(suspicious_syscalls) / sizeof(suspicious_syscalls[0])); i++) {
                    if (strstr(symbol, suspicious_syscalls[i])) {
                        syscall->is_hooked = 1;
                        result->hooked_syscalls++;
                        snprintf(syscall->hooking_module, sizeof(syscall->hooking_module), "unknown");
                        break;
                    }
                }

                result->total_syscalls++;
            }
        }
    }

    fclose(kallsyms);
    return 0;
}

int scan_running_processes(kernel_scan_result_t *result) {
    DIR *proc_dir = opendir("/proc");
    if (!proc_dir) {
        return -1;
    }

    struct dirent *entry;
    result->total_processes = 0;
    result->hidden_processes = 0;
    result->suspicious_processes = 0;

    while ((entry = readdir(proc_dir)) != NULL && result->total_processes < MAX_PROCESSES) {
        if (!isdigit(entry->d_name[0])) continue;

        pid_t pid = atoi(entry->d_name);
        process_info_t *process = &result->processes[result->total_processes];

        process->pid = pid;
        process->hidden_from_ps = 0;
        process->suspicious_behavior = 0;

        char stat_path[256], exe_path[256], cmdline_path[256];
        snprintf(stat_path, sizeof(stat_path), "/proc/%d/stat", pid);
        snprintf(exe_path, sizeof(exe_path), "/proc/%d/exe", pid);
        snprintf(cmdline_path, sizeof(cmdline_path), "/proc/%d/cmdline", pid);

        FILE *stat_file = fopen(stat_path, "r");
        if (stat_file) {
            fscanf(stat_file, "%d (%63s %*c %d %*d %*d %*d %*d %*u %*u %*u %*u %*u %lu %lu",
                   &process->pid, process->comm, &process->ppid,
                   &process->vm_size, &process->vm_rss);
            fclose(stat_file);
        }

        if (readlink(exe_path, process->exe_path, sizeof(process->exe_path) - 1) == -1) {
            strcpy(process->exe_path, "unknown");
            if (errno == ENOENT || errno == EACCES) {
                process->suspicious_behavior |= 0x01;
            }
        }

        for (int i = 0; i < (int)(sizeof(known_rootkit_patterns) / sizeof(known_rootkit_patterns[0])); i++) {
            if (strstr(process->comm, known_rootkit_patterns[i]) ||
                strstr(process->exe_path, known_rootkit_patterns[i])) {
                process->suspicious_behavior |= 0x02;
                result->suspicious_processes++;
                break;
            }
        }

        if (is_process_hidden(pid)) {
            process->hidden_from_ps = 1;
            result->hidden_processes++;
            process->suspicious_behavior |= 0x04;
        }

        get_process_network_connections(pid, process->network_connections);

        char maps_path[256];
        snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", pid);
        FILE *maps_file = fopen(maps_path, "r");
        if (maps_file) {
            char maps_line[512];
            strcpy(process->open_files, "");
            while (fgets(maps_line, sizeof(maps_line), maps_file)) {
                if (strstr(maps_line, ".so") || strstr(maps_line, "lib")) {
                    char *filename = strrchr(maps_line, '/');
                    if (filename && strlen(process->open_files) < 1900) {
                        strcat(process->open_files, filename + 1);
                        strcat(process->open_files, ";");
                    }
                }
            }
            fclose(maps_file);
        }

        result->total_processes++;
    }

    closedir(proc_dir);
    return 0;
}

int scan_memory_mappings(kernel_scan_result_t *result) {
    FILE *maps_file = fopen("/proc/self/maps", "r");
    if (!maps_file) {
        return -1;
    }

    char line[512];
    result->total_memory_regions = 0;
    result->suspicious_regions = 0;

    while (fgets(line, sizeof(line), maps_file) && result->total_memory_regions < MAX_MEMORY_REGIONS) {
        memory_region_t *region = &result->memory_regions[result->total_memory_regions];

        sscanf(line, "%lx-%lx %7s %lx %15s %lu %4095s",
               &region->start_address, &region->end_address, region->permissions,
               &region->offset, region->device, &region->inode, region->pathname);

        region->is_executable = (strchr(region->permissions, 'x') != NULL);
        region->is_writable = (strchr(region->permissions, 'w') != NULL);
        region->suspicious_flags = 0;

        if (region->is_executable && region->is_writable) {
            region->suspicious_flags |= 0x01;
            result->suspicious_regions++;
        }

        if (strstr(region->pathname, "/tmp/") || strstr(region->pathname, "/dev/shm/")) {
            region->suspicious_flags |= 0x02;
        }

        if (region->inode == 0 && strlen(region->pathname) == 0) {
            region->suspicious_flags |= 0x04;
        }

        result->total_memory_regions++;
    }

    fclose(maps_file);
    return 0;
}

int scan_file_system_mounts(kernel_scan_result_t *result) {
    FILE *mounts_file = fopen("/proc/mounts", "r");
    if (!mounts_file) {
        return -1;
    }

    char line[1024];
    result->total_mounts = 0;
    result->suspicious_mounts = 0;

    while (fgets(line, sizeof(line), mounts_file) && result->total_mounts < 64) {
        mount_info_t *mount = &result->mounts[result->total_mounts];

        sscanf(line, "%31s %4095s %31s %255s",
               mount->device, mount->mount_point, mount->filesystem, mount->options);

        mount->is_suspicious = 0;
        mount->is_hidden = 0;
        mount->is_readonly = (strstr(mount->options, "ro") != NULL);
        mount->mount_time = time(NULL);

        if (strstr(mount->filesystem, "tmpfs") &&
            (strstr(mount->mount_point, "/dev/shm") || strstr(mount->mount_point, "/tmp"))) {
            mount->is_suspicious = 1;
            result->suspicious_mounts++;
        }

        if (strstr(mount->options, "noexec") == NULL && strstr(mount->mount_point, "/tmp")) {
            mount->is_suspicious = 1;
        }

        if (strstr(mount->device, "/dev/loop") || strstr(mount->filesystem, "overlay")) {
            mount->is_suspicious = 1;
        }

        result->total_mounts++;
    }

    fclose(mounts_file);
    return 0;
}

int check_kernel_integrity(kernel_scan_result_t *result) {
    strcpy(result->integrity_issues, "");

    for (int i = 0; i < (int)(sizeof(critical_system_files) / sizeof(critical_system_files[0])); i++) {
        struct stat file_stat;
        if (stat(critical_system_files[i], &file_stat) != 0) {
            char issue[256];
            snprintf(issue, sizeof(issue), "Missing critical file: %s;", critical_system_files[i]);
            strcat(result->integrity_issues, issue);
            continue;
        }

        if (!(file_stat.st_mode & S_IRUSR)) {
            char issue[256];
            snprintf(issue, sizeof(issue), "Unreadable file: %s;", critical_system_files[i]);
            strcat(result->integrity_issues, issue);
        }

        if (file_stat.st_mode & S_IWOTH) {
            char issue[256];
            snprintf(issue, sizeof(issue), "World-writable file: %s;", critical_system_files[i]);
            strcat(result->integrity_issues, issue);
        }
    }

    FILE *version_file = fopen("/proc/version", "r");
    if (version_file) {
        char version_line[512];
        if (fgets(version_line, sizeof(version_line), version_file)) {
            if (strstr(version_line, "PREEMPT") || strstr(version_line, "DEBUG")) {
                strcat(result->integrity_issues, "Development kernel detected;");
            }
        }
        fclose(version_file);
    }

    return 0;
}

int detect_rootkits(kernel_scan_result_t *result) {
    int rootkits_detected = 0;

    for (int i = 0; i < result->total_modules; i++) {
        if (result->modules[i].suspicious_flags & 0x01) {
            rootkits_detected++;
            char threat[256];
            snprintf(threat, sizeof(threat), "Potential rootkit module: %s;",
                    result->modules[i].module_name);
            strcat(result->detected_threats, threat);
        }
    }

    for (int i = 0; i < result->total_processes; i++) {
        if (result->processes[i].suspicious_behavior & 0x06) {
            rootkits_detected++;
            char threat[256];
            snprintf(threat, sizeof(threat), "Suspicious process: %s (PID: %d);",
                    result->processes[i].comm, result->processes[i].pid);
            strcat(result->detected_threats, threat);
        }
    }

    DIR *proc_dir = opendir("/proc");
    if (proc_dir) {
        struct dirent *entry;
        while ((entry = readdir(proc_dir)) != NULL) {
            if (strncmp(entry->d_name, ".", 1) == 0) continue;

            for (int i = 0; i < (int)(sizeof(known_rootkit_patterns) / sizeof(known_rootkit_patterns[0])); i++) {
                if (strstr(entry->d_name, known_rootkit_patterns[i])) {
                    rootkits_detected++;
                    char threat[256];
                    snprintf(threat, sizeof(threat), "Suspicious proc entry: %s;", entry->d_name);
                    strcat(result->detected_threats, threat);
                    break;
                }
            }
        }
        closedir(proc_dir);
    }

    return rootkits_detected;
}

int detect_kernel_exploits(kernel_scan_result_t *result) {
    int exploits_detected = 0;

    FILE *dmesg_file = popen("dmesg | tail -100", "r");
    if (dmesg_file) {
        char line[512];
        while (fgets(line, sizeof(line), dmesg_file)) {
            if (strstr(line, "Oops:") || strstr(line, "BUG:") ||
                strstr(line, "panic") || strstr(line, "segfault")) {
                exploits_detected++;
                char threat[256];
                snprintf(threat, sizeof(threat), "Kernel error detected: %.100s;", line);
                strcat(result->detected_threats, threat);
            }
        }
        pclose(dmesg_file);
    }

    for (int i = 0; i < result->total_memory_regions; i++) {
        if (result->memory_regions[i].suspicious_flags & 0x01) {
            exploits_detected++;
            strcat(result->detected_threats, "Executable/writable memory region detected;");
        }
    }

    return exploits_detected;
}

int detect_privilege_escalation(kernel_scan_result_t *result) {
    int escalations_detected = 0;

    for (int i = 0; i < result->total_processes; i++) {
        if (result->processes[i].pid != 0 && result->processes[i].ppid == 0) {
            escalations_detected++;
            char threat[256];
            snprintf(threat, sizeof(threat), "Orphaned root process: %s (PID: %d);",
                    result->processes[i].comm, result->processes[i].pid);
            strcat(result->detected_threats, threat);
        }
    }

    FILE *suid_file = popen("find /usr/bin /bin /sbin -perm -4000 2>/dev/null", "r");
    if (suid_file) {
        char path[512];
        int suid_count = 0;
        while (fgets(path, sizeof(path), suid_file) && suid_count < 50) {
            suid_count++;
            for (int i = 0; i < (int)(sizeof(known_rootkit_patterns) / sizeof(known_rootkit_patterns[0])); i++) {
                if (strstr(path, known_rootkit_patterns[i])) {
                    escalations_detected++;
                    char threat[256];
                    snprintf(threat, sizeof(threat), "Suspicious SUID binary: %.200s;", path);
                    strcat(result->detected_threats, threat);
                    break;
                }
            }
        }
        pclose(suid_file);
    }

    return escalations_detected;
}

int detect_code_injection(kernel_scan_result_t *result) {
    int injections_detected = 0;

    for (int i = 0; i < result->total_processes; i++) {
        char maps_path[256];
        snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", result->processes[i].pid);

        FILE *maps_file = fopen(maps_path, "r");
        if (maps_file) {
            char line[512];
            while (fgets(line, sizeof(line), maps_file)) {
                if (strstr(line, "rwx") && strstr(line, "[heap]")) {
                    injections_detected++;
                    char threat[256];
                    snprintf(threat, sizeof(threat), "Executable heap in process %d;",
                            result->processes[i].pid);
                    strcat(result->detected_threats, threat);
                    break;
                }
            }
            fclose(maps_file);
        }
    }

    return injections_detected;
}

int detect_memory_corruption(kernel_scan_result_t *result) {
    int corruptions_detected = 0;

    FILE *slabinfo = fopen("/proc/slabinfo", "r");
    if (slabinfo) {
        char line[256];
        while (fgets(line, sizeof(line), slabinfo)) {
            if (strstr(line, "kmalloc") || strstr(line, "size-")) {
                unsigned long active_objs, num_objs, objsize, objperslab;
                char name[64];
                if (sscanf(line, "%63s %lu %lu %lu %lu",
                          name, &active_objs, &num_objs, &objsize, &objperslab) == 5) {
                    if (active_objs > num_objs * 2) {
                        corruptions_detected++;
                        char threat[256];
                        snprintf(threat, sizeof(threat), "Suspicious slab allocation: %s;", name);
                        strcat(result->detected_threats, threat);
                    }
                }
            }
        }
        fclose(slabinfo);
    }

    return corruptions_detected;
}

int analyze_kernel_symbols(kernel_scan_result_t *result) {
    FILE *kallsyms = fopen("/proc/kallsyms", "r");
    if (!kallsyms) {
        return -1;
    }

    char line[512];
    int suspicious_symbols = 0;

    while (fgets(line, sizeof(line), kallsyms)) {
        for (int i = 0; i < (int)(sizeof(known_rootkit_patterns) / sizeof(known_rootkit_patterns[0])); i++) {
            if (strstr(line, known_rootkit_patterns[i])) {
                suspicious_symbols++;
                char threat[256];
                snprintf(threat, sizeof(threat), "Suspicious kernel symbol: %.100s;", line);
                strcat(result->detected_threats, threat);
                break;
            }
        }
    }

    fclose(kallsyms);
    return suspicious_symbols;
}

int analyze_proc_filesystem(kernel_scan_result_t *result) {
    DIR *proc_dir = opendir("/proc/sys/kernel");
    if (!proc_dir) {
        return -1;
    }

    struct dirent *entry;
    while ((entry = readdir(proc_dir)) != NULL) {
        if (entry->d_type != DT_REG) continue;

        char path[512];
        snprintf(path, sizeof(path), "/proc/sys/kernel/%s", entry->d_name);

        if (strcmp(entry->d_name, "kptr_restrict") == 0) {
            FILE *file = fopen(path, "r");
            if (file) {
                int value;
                if (fscanf(file, "%d", &value) == 1 && value == 0) {
                    strcat(result->security_recommendations, "Enable kptr_restrict;");
                }
                fclose(file);
            }
        }

        if (strcmp(entry->d_name, "dmesg_restrict") == 0) {
            FILE *file = fopen(path, "r");
            if (file) {
                int value;
                if (fscanf(file, "%d", &value) == 1 && value == 0) {
                    strcat(result->security_recommendations, "Enable dmesg_restrict;");
                }
                fclose(file);
            }
        }
    }

    closedir(proc_dir);
    return 0;
}

int analyze_sysfs_entries(kernel_scan_result_t *result) {
    DIR *sysfs_dir = opendir("/sys/module");
    if (!sysfs_dir) {
        return -1;
    }

    struct dirent *entry;
    while ((entry = readdir(sysfs_dir)) != NULL) {
        if (entry->d_type != DT_DIR) continue;

        for (int i = 0; i < (int)(sizeof(known_rootkit_patterns) / sizeof(known_rootkit_patterns[0])); i++) {
            if (strstr(entry->d_name, known_rootkit_patterns[i])) {
                char threat[256];
                snprintf(threat, sizeof(threat), "Suspicious sysfs module: %s;", entry->d_name);
                strcat(result->detected_threats, threat);
                break;
            }
        }
    }

    closedir(sysfs_dir);
    return 0;
}

int analyze_security_modules(kernel_scan_result_t *result) {
    FILE *lsm_file = fopen("/sys/kernel/security/lsm", "r");
    if (lsm_file) {
        char lsm_list[256];
        if (fgets(lsm_list, sizeof(lsm_list), lsm_file)) {
            if (!strstr(lsm_list, "selinux") && !strstr(lsm_list, "apparmor")) {
                strcat(result->security_recommendations, "Enable MAC (SELinux/AppArmor);");
            }
        }
        fclose(lsm_file);
    }

    FILE *aslr_file = fopen("/proc/sys/kernel/randomize_va_space", "r");
    if (aslr_file) {
        int aslr_value;
        if (fscanf(aslr_file, "%d", &aslr_value) == 1 && aslr_value < 2) {
            strcat(result->security_recommendations, "Enable full ASLR;");
        }
        fclose(aslr_file);
    }

    return 0;
}

int load_threat_signatures(void) {
    signature_count = 0;

    strcpy(threat_signatures[signature_count].threat_name, "Adore Rootkit");
    strcpy(threat_signatures[signature_count].description, "Advanced kernel-level rootkit");
    strcpy(threat_signatures[signature_count].indicators, "adore,/proc/adore");
    threat_signatures[signature_count].severity_level = 4;
    signature_count++;

    strcpy(threat_signatures[signature_count].threat_name, "LRK Rootkit");
    strcpy(threat_signatures[signature_count].description, "Linux Rootkit");
    strcpy(threat_signatures[signature_count].indicators, "lrk,lrkd");
    threat_signatures[signature_count].severity_level = 4;
    signature_count++;

    strcpy(threat_signatures[signature_count].threat_name, "Knark Rootkit");
    strcpy(threat_signatures[signature_count].description, "Kernel module rootkit");
    strcpy(threat_signatures[signature_count].indicators, "knark,hidef");
    threat_signatures[signature_count].severity_level = 4;
    signature_count++;

    return signature_count;
}

int compare_with_known_threats(const char *data, char *threat_name) {
    for (int i = 0; i < signature_count; i++) {
        char *indicator = strtok(threat_signatures[i].indicators, ",");
        while (indicator != NULL) {
            if (strstr(data, indicator)) {
                strcpy(threat_name, threat_signatures[i].threat_name);
                return threat_signatures[i].severity_level;
            }
            indicator = strtok(NULL, ",");
        }
    }
    return 0;
}

int calculate_file_hash(const char *filepath, unsigned char *hash) {
    memset(hash, 0, 32);

    FILE *file = fopen(filepath, "rb");
    if (!file) return -1;

    unsigned char buffer[4096];
    size_t bytes_read;
    unsigned int simple_hash = 0;

    while ((bytes_read = fread(buffer, 1, sizeof(buffer), file)) > 0) {
        for (size_t i = 0; i < bytes_read; i++) {
            simple_hash = simple_hash * 31 + buffer[i];
        }
    }

    fclose(file);
    memcpy(hash, &simple_hash, sizeof(simple_hash));
    return 0;
}

int check_file_integrity(const char *filepath, const char *expected_hash) {
    unsigned char actual_hash[32];
    if (calculate_file_hash(filepath, actual_hash) != 0) {
        return -1;
    }

    unsigned int expected_hash_int = (unsigned int)strtoul(expected_hash, NULL, 16);
    unsigned int actual_hash_int;
    memcpy(&actual_hash_int, actual_hash, sizeof(actual_hash_int));

    return (expected_hash_int == actual_hash_int) ? 0 : 1;
}

int is_process_hidden(pid_t pid) {
    FILE *ps_pipe = popen("ps aux", "r");
    if (!ps_pipe) return 0;

    int found_in_ps = 0;
    char line[256];
    while (fgets(line, sizeof(line), ps_pipe)) {
        if (strstr(line, " ") && atoi(strchr(line, ' ') + 1) == pid) {
            found_in_ps = 1;
            break;
        }
    }
    pclose(ps_pipe);

    char proc_path[64];
    snprintf(proc_path, sizeof(proc_path), "/proc/%d", pid);
    struct stat proc_stat;
    int exists_in_proc = (stat(proc_path, &proc_stat) == 0);

    return (exists_in_proc && !found_in_ps);
}

int get_process_network_connections(pid_t pid, char *connections) {
    strcpy(connections, "");

    char fd_path[256];
    snprintf(fd_path, sizeof(fd_path), "/proc/%d/fd", pid);

    DIR *fd_dir = opendir(fd_path);
    if (!fd_dir) return -1;

    struct dirent *entry;
    while ((entry = readdir(fd_dir)) != NULL) {
        if (!isdigit(entry->d_name[0])) continue;

        char link_path[512], link_target[512];
        snprintf(link_path, sizeof(link_path), "%s/%s", fd_path, entry->d_name);

        ssize_t len = readlink(link_path, link_target, sizeof(link_target) - 1);
        if (len > 0) {
            link_target[len] = '\0';
            if (strncmp(link_target, "socket:", 7) == 0) {
                if (strlen(connections) < 900) {
                    strcat(connections, entry->d_name);
                    strcat(connections, ",");
                }
            }
        }
    }

    closedir(fd_dir);
    return 0;
}

void print_kernel_scan_summary(kernel_scan_result_t *result) {
    printf("\n=== Kernel Security Scan Summary ===\n");
    printf("Scan Time: %s", ctime(&result->scan_timestamp));
    printf("Kernel Version: %s\n", result->kernel_version);
    printf("Overall Threat Level: %d/4\n\n", result->overall_threat_level);

    printf("Modules Scanned: %d (Suspicious: %d, Hidden: %d)\n",
           result->total_modules, result->suspicious_modules, result->hidden_modules);

    printf("System Calls: %d (Hooked: %d)\n",
           result->total_syscalls, result->hooked_syscalls);

    printf("Processes: %d (Hidden: %d, Suspicious: %d)\n",
           result->total_processes, result->hidden_processes, result->suspicious_processes);

    printf("Memory Regions: %d (Suspicious: %d)\n",
           result->total_memory_regions, result->suspicious_regions);

    printf("Mounts: %d (Suspicious: %d)\n",
           result->total_mounts, result->suspicious_mounts);

    if (strlen(result->detected_threats) > 0) {
        printf("\nDetected Threats:\n%s\n", result->detected_threats);
    }

    if (strlen(result->integrity_issues) > 0) {
        printf("Integrity Issues:\n%s\n", result->integrity_issues);
    }

    if (strlen(result->security_recommendations) > 0) {
        printf("Security Recommendations:\n%s\n", result->security_recommendations);
    }
}

void generate_detailed_report(kernel_scan_result_t *result, const char *output_file) {
    FILE *report = fopen(output_file, "w");
    if (!report) return;

    fprintf(report, "KERNEL SECURITY SCAN REPORT\n");
    fprintf(report, "===========================\n\n");
    fprintf(report, "Scan Timestamp: %s", ctime(&result->scan_timestamp));
    fprintf(report, "Kernel Version: %s\n", result->kernel_version);
    fprintf(report, "Threat Level: %d/4\n\n", result->overall_threat_level);

    fprintf(report, "LOADED KERNEL MODULES (%d total):\n", result->total_modules);
    for (int i = 0; i < result->total_modules; i++) {
        kernel_module_info_t *mod = &result->modules[i];
        fprintf(report, "  %s: Base=0x%lx Size=%lu Refs=%d State=%s",
                mod->module_name, mod->base_address, mod->size,
                mod->ref_count, mod->state);
        if (mod->suspicious_flags) {
            fprintf(report, " [SUSPICIOUS: 0x%x]", mod->suspicious_flags);
        }
        fprintf(report, "\n");
    }

    fprintf(report, "\nRUNNING PROCESSES (%d total):\n", result->total_processes);
    for (int i = 0; i < result->total_processes; i++) {
        process_info_t *proc = &result->processes[i];
        fprintf(report, "  PID:%d PPID:%d CMD:%s EXE:%s",
                proc->pid, proc->ppid, proc->comm, proc->exe_path);
        if (proc->suspicious_behavior || proc->hidden_from_ps) {
            fprintf(report, " [SUSPICIOUS: 0x%x HIDDEN:%d]",
                    proc->suspicious_behavior, proc->hidden_from_ps);
        }
        fprintf(report, "\n");
    }

    fprintf(report, "\nDETECTED THREATS:\n%s\n", result->detected_threats);
    fprintf(report, "\nINTEGRITY ISSUES:\n%s\n", result->integrity_issues);
    fprintf(report, "\nRECOMMENDATIONS:\n%s\n", result->security_recommendations);

    fclose(report);
    printf("[*] Detailed report saved to: %s\n", output_file);
}

void print_threat_analysis(kernel_scan_result_t *result) {
    printf("\n=== Threat Analysis ===\n");

    if (result->overall_threat_level >= 3) {
        printf("[CRITICAL] High-risk threats detected!\n");
        printf("  - Immediate action required\n");
        printf("  - System may be compromised\n");
        printf("  - Consider system isolation\n");
    } else if (result->overall_threat_level == 2) {
        printf("[WARNING] Moderate security concerns\n");
        printf("  - Investigation recommended\n");
        printf("  - Monitor system behavior\n");
    } else {
        printf("[INFO] System appears secure\n");
        printf("  - No major threats detected\n");
        printf("  - Regular monitoring advised\n");
    }  

    printf("\nThreat Summary:\n");
    printf("  Suspicious Modules: %d\n", result->suspicious_modules);
    printf("  Hidden Processes: %d\n", result->hidden_processes);
    printf("  Hooked Syscalls: %d\n", result->hooked_syscalls);
    printf("  Memory Anomalies: %d\n", result->suspicious_regions);

    if (result->suspicious_modules > 0) {
        printf("\nSuspicious Modules Detected:\n");
        for (int i = 0; i < result->total_modules; i++) {
            if (result->modules[i].suspicious_flags) {
                printf("  - %s (flags: 0x%x)\n",
                       result->modules[i].module_name,
                       result->modules[i].suspicious_flags);
            }
        }
    }
}