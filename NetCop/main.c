#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netdb.h>
#include <pcap.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/proc_info.h>
#include <sys/stat.h>
#include <time.h>
#include <libproc.h>
#include <unistd.h>

static volatile sig_atomic_t running = 1;
static int opened = 0;
static pthread_mutex_t log_mutex = PTHREAD_MUTEX_INITIALIZER;
static FILE *log_file;
static char log_path[PATH_MAX];
static uid_t log_owner_uid;
static gid_t log_owner_gid;
static const long long max_log_size = 5 * 1024 * 1024;
static const int retained_logs = 3;
static const size_t max_flow_count = 10000;
static const time_t flow_idle_seconds = 30;
static const time_t live_flow_update_seconds = 2;
static const time_t closed_flow_suppression_seconds = 2;
#define RECENT_CLOSED_FLOW_CAPACITY 1024
#define PENDING_FLOW_LOG_CAPACITY 1024
#define REVERSE_DNS_CACHE_CAPACITY 2048
#define DNS_HOST_CACHE_CAPACITY 4096
#define DNS_ANSWER_FILTER "udp src port 53 or tcp src port 53 or udp src port 5353"
#define REVERSE_DNS_WORKER_COUNT 4
static pthread_mutex_t flow_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t socket_owner_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t reverse_dns_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t dns_host_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t reverse_dns_condition = PTHREAD_COND_INITIALIZER;

typedef struct {
    int protocol;
    int family;
    unsigned local_port;
    unsigned remote_port;
    char local_address[INET6_ADDRSTRLEN];
    char remote_address[INET6_ADDRSTRLEN];
    pid_t process_id;
    char process_name[64];
} socket_owner;

static socket_owner *socket_owners;
static size_t socket_owner_count;

static void log_message(const char *level, const char *format, ...);

typedef struct {
    char interface_name[IFNAMSIZ];
    char source[INET6_ADDRSTRLEN];
    char destination[INET6_ADDRSTRLEN];
    unsigned source_port;
    unsigned destination_port;
    char protocol[16];
    time_t closed_at;
} recent_closed_flow;

static recent_closed_flow recent_closed_flows[RECENT_CLOSED_FLOW_CAPACITY];
static size_t recent_closed_flow_cursor;

typedef struct flow_entry {
    char interface_name[IFNAMSIZ];
    char source[INET6_ADDRSTRLEN];
    char destination[INET6_ADDRSTRLEN];
    unsigned source_port;
    unsigned destination_port;
    char protocol[16];
    pid_t process_id;
    char process_name[64];
    char app_name[256];
    uint64_t flow_id;
    uint64_t packet_count;
    uint64_t last_live_packet_count;
    time_t last_live_logged;
    uint64_t captured_bytes;
    time_t first_seen;
    time_t last_seen;
    struct flow_entry *next;
} flow_entry;

static flow_entry *flows;
static size_t flow_count;
static uint64_t next_flow_id = 1;
static uint32_t flow_session_id;

typedef struct {
    flow_entry flow;
    char end_reason[16];
} pending_flow_log;

typedef struct {
    char address[INET6_ADDRSTRLEN];
    char hostname[NI_MAXHOST];
    int has_hostname;
} reverse_dns_entry;

typedef struct {
    char address[INET6_ADDRSTRLEN];
    char hostname[NI_MAXHOST];
    time_t expires_at;
} dns_host_entry;

static pending_flow_log pending_flow_logs[PENDING_FLOW_LOG_CAPACITY];
static reverse_dns_entry reverse_dns_cache[REVERSE_DNS_CACHE_CAPACITY];
static dns_host_entry dns_host_cache[DNS_HOST_CACHE_CAPACITY];
static pthread_t reverse_dns_threads[REVERSE_DNS_WORKER_COUNT];
static size_t pending_flow_log_head;
static size_t pending_flow_log_tail;
static size_t pending_flow_log_count;
static size_t reverse_dns_thread_count;
static size_t reverse_dns_cache_cursor;
static size_t dns_host_cache_cursor;
static int reverse_dns_stopping;

static int compare_socket_owners(const void *left, const void *right) {
    const socket_owner *first = left;
    const socket_owner *second = right;
    if (first->protocol != second->protocol) return first->protocol < second->protocol ? -1 : 1;
    if (first->local_port != second->local_port) return first->local_port < second->local_port ? -1 : 1;
    return 0;
}

static int append_socket_owner(socket_owner **owners, size_t *count, size_t *capacity, const socket_owner *owner) {
    if (*count == *capacity) {
        size_t next_capacity = *capacity == 0 ? 256 : *capacity * 2;
        socket_owner *next_owners = realloc(*owners, next_capacity * sizeof(socket_owner));
        if (next_owners == NULL) return -1;
        *owners = next_owners;
        *capacity = next_capacity;
    }
    (*owners)[(*count)++] = *owner;
    return 0;
}

static size_t refresh_socket_owners(void) {
    int pid_buffer_size = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    if (pid_buffer_size <= 0) {
        log_message("WARN", "Cannot enumerate processes for socket attribution");
        return 0;
    }
    pid_t *process_ids = calloc(1, (size_t)pid_buffer_size + sizeof(pid_t) * 128);
    if (process_ids == NULL) return 0;
    int process_bytes = proc_listpids(PROC_ALL_PIDS, 0, process_ids, pid_buffer_size + (int)(sizeof(pid_t) * 128));
    if (process_bytes < 0) {
        free(process_ids);
        log_message("WARN", "Process enumeration failed: %s", strerror(errno));
        return 0;
    }
    size_t process_count = (size_t)process_bytes / sizeof(pid_t);
    socket_owner *next_owners = NULL;
    size_t next_count = 0;
    size_t next_capacity = 0;
    for (size_t process_index = 0; process_index < process_count; process_index++) {
        pid_t process_id = process_ids[process_index];
        if (process_id <= 0) continue;
        int descriptor_bytes = proc_pidinfo(process_id, PROC_PIDLISTFDS, 0, NULL, 0);
        if (descriptor_bytes < (int)sizeof(struct proc_fdinfo) || descriptor_bytes > 4 * 1024 * 1024) continue;
        struct proc_fdinfo *descriptors = malloc((size_t)descriptor_bytes);
        if (descriptors == NULL) continue;
        int listed_bytes = proc_pidinfo(process_id, PROC_PIDLISTFDS, 0, descriptors, descriptor_bytes);
        if (listed_bytes <= 0) {
            free(descriptors);
            continue;
        }
        char process_name[64] = {0};
        proc_name(process_id, process_name, sizeof(process_name));
        size_t descriptor_count = (size_t)listed_bytes / sizeof(struct proc_fdinfo);
        for (size_t descriptor_index = 0; descriptor_index < descriptor_count; descriptor_index++) {
            if (descriptors[descriptor_index].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
            struct socket_fdinfo descriptor_info;
            memset(&descriptor_info, 0, sizeof(descriptor_info));
            int info_bytes = proc_pidfdinfo(process_id, descriptors[descriptor_index].proc_fd, PROC_PIDFDSOCKETINFO, &descriptor_info, sizeof(descriptor_info));
            if (info_bytes != sizeof(descriptor_info)) continue;
            struct in_sockinfo *internet_socket = NULL;
            int protocol = descriptor_info.psi.soi_protocol;
            if (descriptor_info.psi.soi_kind == SOCKINFO_TCP) {
                protocol = IPPROTO_TCP;
                internet_socket = &descriptor_info.psi.soi_proto.pri_tcp.tcpsi_ini;
            } else if (descriptor_info.psi.soi_kind == SOCKINFO_IN) {
                internet_socket = &descriptor_info.psi.soi_proto.pri_in;
            }
            if (internet_socket == NULL || (protocol != IPPROTO_TCP && protocol != IPPROTO_UDP)) continue;
            socket_owner owner = { .protocol = protocol, .process_id = process_id };
            owner.local_port = ntohs((uint16_t)internet_socket->insi_lport);
            owner.remote_port = ntohs((uint16_t)internet_socket->insi_fport);
            if (owner.local_port == 0) continue;
            if ((internet_socket->insi_vflag & INI_IPV4) != 0) {
                owner.family = AF_INET;
                inet_ntop(AF_INET, &internet_socket->insi_laddr.ina_46.i46a_addr4, owner.local_address, sizeof(owner.local_address));
                inet_ntop(AF_INET, &internet_socket->insi_faddr.ina_46.i46a_addr4, owner.remote_address, sizeof(owner.remote_address));
            } else if ((internet_socket->insi_vflag & INI_IPV6) != 0) {
                owner.family = AF_INET6;
                inet_ntop(AF_INET6, &internet_socket->insi_laddr.ina_6, owner.local_address, sizeof(owner.local_address));
                inet_ntop(AF_INET6, &internet_socket->insi_faddr.ina_6, owner.remote_address, sizeof(owner.remote_address));
            } else {
                continue;
            }
            snprintf(owner.process_name, sizeof(owner.process_name), "%s", process_name[0] == '\0' ? "unknown" : process_name);
            if (append_socket_owner(&next_owners, &next_count, &next_capacity, &owner) != 0) break;
        }
        free(descriptors);
    }
    free(process_ids);
    qsort(next_owners, next_count, sizeof(socket_owner), compare_socket_owners);
    pthread_mutex_lock(&socket_owner_mutex);
    free(socket_owners);
    socket_owners = next_owners;
    socket_owner_count = next_count;
    pthread_mutex_unlock(&socket_owner_mutex);
    return next_count;
}

static int address_matches(const char *socket_address, const char *packet_address, int family) {
    if (strcmp(socket_address, packet_address) == 0) return 1;
    if (family == AF_INET) return strcmp(socket_address, "0.0.0.0") == 0;
    return strcmp(socket_address, "::") == 0;
}

static int resolve_socket_owner(int protocol, const char *source, unsigned source_port, const char *destination, unsigned destination_port, pid_t *process_id, char *process_name, size_t process_name_size) {
    *process_id = 0;
    if (process_name_size > 0) snprintf(process_name, process_name_size, "unknown");
    int family = strchr(source, ':') == NULL ? AF_INET : AF_INET6;
    pid_t matched_pid = 0;
    char matched_name[64] = {0};
    int ambiguous = 0;
    pthread_mutex_lock(&socket_owner_mutex);
    size_t lower = 0;
    size_t upper = socket_owner_count;
    while (lower < upper) {
        size_t middle = lower + (upper - lower) / 2;
        socket_owner *owner = &socket_owners[middle];
        if (owner->protocol < protocol || (owner->protocol == protocol && owner->local_port < source_port)) lower = middle + 1;
        else upper = middle;
    }
    for (size_t index = lower; index < socket_owner_count; index++) {
        socket_owner *owner = &socket_owners[index];
        if (owner->protocol != protocol || owner->local_port != source_port) break;
        if (owner->family != family) continue;
        if (!address_matches(owner->local_address, source, family)) continue;
        if (owner->remote_port != 0 && (owner->remote_port != destination_port || strcmp(owner->remote_address, destination) != 0)) continue;
        if (matched_pid != 0 && matched_pid != owner->process_id) {
            ambiguous = 1;
            break;
        }
        matched_pid = owner->process_id;
        snprintf(matched_name, sizeof(matched_name), "%s", owner->process_name);
    }
    pthread_mutex_unlock(&socket_owner_mutex);
    if (matched_pid == 0 || ambiguous) return 0;
    *process_id = matched_pid;
    if (process_name_size > 0) snprintf(process_name, process_name_size, "%s", matched_name);
    return 1;
}

static void *socket_owner_refresh_thread(void *unused) {
    (void)unused;
    int first_refresh = 1;
    struct timespec last_report = {0};
    while (running) {
        struct timespec scan_started;
        struct timespec scan_finished;
        clock_gettime(CLOCK_MONOTONIC, &scan_started);
        size_t owner_count = refresh_socket_owners();
        clock_gettime(CLOCK_MONOTONIC, &scan_finished);
        long long scan_milliseconds = (long long)(scan_finished.tv_sec - scan_started.tv_sec) * 1000 + (scan_finished.tv_nsec - scan_started.tv_nsec) / 1000000;
        if (first_refresh || scan_finished.tv_sec - last_report.tv_sec >= 30) {
            log_message("INFO", "Socket attribution cache %s with %zu TCP/UDP sockets; scan_ms=%lld", first_refresh ? "initialized" : "refreshed", owner_count, scan_milliseconds);
            last_report = scan_finished;
            first_refresh = 0;
        }
        for (int interval = 0; interval < 5 && running; interval++) usleep(100000);
    }
    return NULL;
}

static void stop_capture(int signal_number) {
    (void)signal_number;
    running = 0;
}

typedef struct {
    const char *interface_name;
    int link_type;
    pid_t process_id;
    const char *process_name;
} capture_context;

typedef struct {
    const char *interface_name;
} interface_argument;

static int create_directory(const char *path) {
    if (mkdir(path, 0755) == 0 || errno == EEXIST) return 0;
    return -1;
}

static void *watch_viewer(void *argument) {
    int queue = (int)(intptr_t)argument;
    struct kevent event;
    while (kevent(queue, NULL, 0, &event, 1, NULL) < 0 && errno == EINTR) {}
    close(queue);
    running = 0;
    return NULL;
}

static int monitor_viewer(const char *argument, uid_t *uid, pthread_t *thread) {
    char *end;
    long pid = strtol(argument, &end, 10);
    if (*end != '\0' || pid <= 1 || pid > INT_MAX) return -1;
    int queue = kqueue();
    if (queue < 0) return -1;
    struct kevent change;
    EV_SET(&change, (uintptr_t)pid, EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, NULL);
    struct proc_bsdinfo info;
    if (kevent(queue, &change, 1, NULL, 0, NULL) < 0 ||
        proc_pidinfo((pid_t)pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info)) != sizeof(info) ||
        pthread_create(thread, NULL, watch_viewer, (void *)(intptr_t)queue) != 0) {
        close(queue);
        return -1;
    }
    *uid = info.pbi_uid;
    return 0;
}

static FILE *open_log_file(void) {
    int flags = O_WRONLY | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;
    int fd = open(log_path, flags | O_CREAT | O_EXCL, 0600);
    if (fd >= 0) {
        if (fchown(fd, log_owner_uid, log_owner_gid) < 0) {
            close(fd);
            return NULL;
        }
    } else if (errno == EEXIST) {
        fd = open(log_path, flags);
    }
    if (fd < 0) return NULL;
    struct stat status;
    if (fstat(fd, &status) < 0 || !S_ISREG(status.st_mode) || status.st_uid != log_owner_uid || fchmod(fd, 0600) < 0) {
        close(fd);
        return NULL;
    }
    FILE *file = fdopen(fd, "a");
    if (file == NULL) close(fd);
    return file;
}

static int initialize_log(struct passwd *user) {
    if (user == NULL || user->pw_dir == NULL) return -1;
    log_owner_uid = user->pw_uid;
    log_owner_gid = user->pw_gid;
    char logs_directory[PATH_MAX];
    char netcop_directory[PATH_MAX];
    if (snprintf(logs_directory, sizeof(logs_directory), "%s/Library/Logs", user->pw_dir) >= (int)sizeof(logs_directory)) return -1;
    if (snprintf(netcop_directory, sizeof(netcop_directory), "%s/NetCop", logs_directory) >= (int)sizeof(netcop_directory)) return -1;
    if (snprintf(log_path, sizeof(log_path), "%s/netcop.log", netcop_directory) >= (int)sizeof(log_path)) return -1;
    if (create_directory(logs_directory) != 0 || create_directory(netcop_directory) != 0) return -1;
    int lock = open(netcop_directory, O_RDONLY | O_DIRECTORY | O_EXLOCK | O_NONBLOCK | O_CLOEXEC);
    if (lock < 0) return errno == EWOULDBLOCK ? 1 : -1;
    log_file = open_log_file();
    if (log_file == NULL) {
        close(lock);
        return -1;
    }
    return 0;
}

static void rotate_log(void) {
    if (log_file != NULL) {
        fclose(log_file);
        log_file = NULL;
    }
    char oldest[PATH_MAX];
    snprintf(oldest, sizeof(oldest), "%s.%d", log_path, retained_logs);
    unlink(oldest);
    for (int index = retained_logs - 1; index >= 1; index--) {
        char source[PATH_MAX];
        char destination[PATH_MAX];
        snprintf(source, sizeof(source), "%s.%d", log_path, index);
        snprintf(destination, sizeof(destination), "%s.%d", log_path, index + 1);
        rename(source, destination);
    }
    char first_backup[PATH_MAX];
    snprintf(first_backup, sizeof(first_backup), "%s.1", log_path);
    rename(log_path, first_backup);
    log_file = open_log_file();
}

static void log_message(const char *level, const char *format, ...) {
    char message[4096];
    va_list arguments;
    va_start(arguments, format);
    vsnprintf(message, sizeof(message), format, arguments);
    va_end(arguments);
    time_t now = time(NULL);
    struct tm local_time;
    localtime_r(&now, &local_time);
    char timestamp[32];
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", &local_time);
    pthread_mutex_lock(&log_mutex);
    if (log_file != NULL) {
        fseek(log_file, 0, SEEK_END);
        long position = ftell(log_file);
        if (position >= 0 && position + (long)strlen(message) + 64 > max_log_size) rotate_log();
    }
    fprintf(stdout, "%s [%s] %s\n", timestamp, level, message);
    fflush(stdout);
    if (log_file != NULL) {
        fprintf(log_file, "%s [%s] %s\n", timestamp, level, message);
        fflush(log_file);
    }
    pthread_mutex_unlock(&log_mutex);
}

static int normalize_dns_hostname(const char *value, char *hostname, size_t hostname_size) {
    size_t length = strlen(value);
    while (length > 0 && value[length - 1] == '.') length--;
    if (length == 0 || length >= hostname_size) return 0;
    for (size_t index = 0; index < length; index++) {
        unsigned char character = (unsigned char)value[index];
        if (character <= 32 || character >= 127 || character == '\"' || character == '\\') return 0;
        hostname[index] = (char)tolower(character);
    }
    hostname[length] = '\0';
    return 1;
}

static int cache_dns_hostname(const char *address, const char *name, uint32_t ttl, time_t now) {
    char normalized[NI_MAXHOST] = {0};
    if (!normalize_dns_hostname(name, normalized, sizeof(normalized))) return 0;
    time_t lifetime = ttl == 0 ? 1 : ttl > 86400 ? 86400 : (time_t)ttl;
    pthread_mutex_lock(&dns_host_mutex);
    dns_host_entry *target = NULL;
    for (size_t index = 0; index < DNS_HOST_CACHE_CAPACITY; index++) {
        dns_host_entry *entry = &dns_host_cache[index];
        if (entry->address[0] == '\0' || entry->expires_at <= now) {
            if (target == NULL) target = entry;
            continue;
        }
        if (strcmp(entry->address, address) == 0) {
            target = entry;
            break;
        }
    }
    if (target == NULL) target = &dns_host_cache[dns_host_cache_cursor++ % DNS_HOST_CACHE_CAPACITY];
    int changed = strcmp(target->address, address) != 0 || strcmp(target->hostname, normalized) != 0;
    snprintf(target->address, sizeof(target->address), "%s", address);
    snprintf(target->hostname, sizeof(target->hostname), "%s", normalized);
    target->expires_at = now + lifetime;
    pthread_mutex_unlock(&dns_host_mutex);
    if (changed) log_message("DNS", "%s -> %s ttl=%u", normalized, address, ttl);
    return changed;
}

static int cached_dns_hostname(const char *address, time_t now, char *hostname, size_t hostname_size) {
    pthread_mutex_lock(&dns_host_mutex);
    for (size_t index = 0; index < DNS_HOST_CACHE_CAPACITY; index++) {
        dns_host_entry *entry = &dns_host_cache[index];
        if (entry->expires_at <= now || strcmp(entry->address, address) != 0) continue;
        snprintf(hostname, hostname_size, "%s", entry->hostname);
        pthread_mutex_unlock(&dns_host_mutex);
        return 1;
    }
    pthread_mutex_unlock(&dns_host_mutex);
    return 0;
}

static int cached_hostname(const char *address, char *hostname, size_t hostname_size) {
    pthread_mutex_lock(&reverse_dns_mutex);
    for (size_t index = 0; index < REVERSE_DNS_CACHE_CAPACITY; index++) {
        reverse_dns_entry *entry = &reverse_dns_cache[index];
        if (entry->address[0] == '\0' || strcmp(entry->address, address) != 0) continue;
        int has_hostname = entry->has_hostname;
        if (has_hostname) snprintf(hostname, hostname_size, "%s", entry->hostname);
        pthread_mutex_unlock(&reverse_dns_mutex);
        return has_hostname;
    }
    pthread_mutex_unlock(&reverse_dns_mutex);
    return 0;
}

static int resolve_hostname(const char *address, char *hostname, size_t hostname_size) {
    if (cached_hostname(address, hostname, hostname_size)) return 1;

    struct sockaddr_storage socket_address;
    memset(&socket_address, 0, sizeof(socket_address));
    socklen_t socket_address_size;
    if (inet_pton(AF_INET, address, &((struct sockaddr_in *)&socket_address)->sin_addr) == 1) {
        ((struct sockaddr_in *)&socket_address)->sin_family = AF_INET;
        socket_address_size = sizeof(struct sockaddr_in);
    } else if (inet_pton(AF_INET6, address, &((struct sockaddr_in6 *)&socket_address)->sin6_addr) == 1) {
        ((struct sockaddr_in6 *)&socket_address)->sin6_family = AF_INET6;
        socket_address_size = sizeof(struct sockaddr_in6);
    } else {
        return 0;
    }

    char resolved_hostname[NI_MAXHOST] = {0};
    int has_hostname = getnameinfo((struct sockaddr *)&socket_address, socket_address_size, resolved_hostname, sizeof(resolved_hostname), NULL, 0, NI_NAMEREQD) == 0;
    if (has_hostname) {
        for (size_t index = 0; resolved_hostname[index] != '\0'; index++) {
            unsigned char character = (unsigned char)resolved_hostname[index];
            if (character < 32 || character == '"' || character == '\\') resolved_hostname[index] = '_';
        }
        snprintf(hostname, hostname_size, "%s", resolved_hostname);
    }

    pthread_mutex_lock(&reverse_dns_mutex);
    reverse_dns_entry *entry = &reverse_dns_cache[reverse_dns_cache_cursor++ % REVERSE_DNS_CACHE_CAPACITY];
    snprintf(entry->address, sizeof(entry->address), "%s", address);
    snprintf(entry->hostname, sizeof(entry->hostname), "%s", has_hostname ? resolved_hostname : "");
    entry->has_hostname = has_hostname;
    pthread_mutex_unlock(&reverse_dns_mutex);
    return has_hostname;
}

static void write_flow_log(const flow_entry *flow, const char *level, const char *end_reason, const char *source_hostname, const char *destination_hostname) {
    struct tm first_time;
    struct tm last_time;
    char first_seen[32];
    char last_seen[32];
    char host_fields[NI_MAXHOST * 2 + 64] = {0};
    size_t host_fields_length = 0;
    localtime_r(&flow->first_seen, &first_time);
    localtime_r(&flow->last_seen, &last_time);
    strftime(first_seen, sizeof(first_seen), "%Y-%m-%d %H:%M:%S", &first_time);
    strftime(last_seen, sizeof(last_seen), "%Y-%m-%d %H:%M:%S", &last_time);
    if (source_hostname[0] != '\0') host_fields_length += (size_t)snprintf(host_fields + host_fields_length, sizeof(host_fields) - host_fields_length, " source_host=\"%s\"", source_hostname);
    if (destination_hostname[0] != '\0') snprintf(host_fields + host_fields_length, sizeof(host_fields) - host_fields_length, " destination_host=\"%s\"", destination_hostname);
    char app_field[sizeof(flow->app_name) + 8] = {0};
    if (flow->app_name[0] != '\0') snprintf(app_field, sizeof(app_field), " app=\"%s\"", flow->app_name);
    log_message(level, "%s %s:%u -> %s:%u %s%s flow_id=%llu pid=%d process=\"%s\" packets=%llu captured_bytes=%llu first_seen=%s last_seen=%s duration_seconds=%lld end_reason=%s%s", flow->interface_name, flow->source, flow->source_port, flow->destination, flow->destination_port, flow->protocol, host_fields, (unsigned long long)flow->flow_id, flow->process_id, flow->process_name, (unsigned long long)flow->packet_count, (unsigned long long)flow->captured_bytes, first_seen, last_seen, (long long)(flow->last_seen - flow->first_seen), end_reason, app_field);
}

static void *reverse_dns_worker(void *unused) {
    (void)unused;
    for (;;) {
        pthread_mutex_lock(&reverse_dns_mutex);
        while (pending_flow_log_count == 0 && !reverse_dns_stopping) pthread_cond_wait(&reverse_dns_condition, &reverse_dns_mutex);
        if (pending_flow_log_count == 0 && reverse_dns_stopping) {
            pthread_mutex_unlock(&reverse_dns_mutex);
            return NULL;
        }
        pending_flow_log pending = pending_flow_logs[pending_flow_log_head];
        pending_flow_log_head = (pending_flow_log_head + 1) % PENDING_FLOW_LOG_CAPACITY;
        pending_flow_log_count--;
        int should_resolve = !reverse_dns_stopping;
        pthread_mutex_unlock(&reverse_dns_mutex);

        char source_hostname[NI_MAXHOST] = {0};
        char destination_hostname[NI_MAXHOST] = {0};
        if (should_resolve) {
            resolve_hostname(pending.flow.source, source_hostname, sizeof(source_hostname));
            if (!cached_dns_hostname(pending.flow.destination, time(NULL), destination_hostname, sizeof(destination_hostname))) {
                resolve_hostname(pending.flow.destination, destination_hostname, sizeof(destination_hostname));
            }
        } else {
            cached_hostname(pending.flow.source, source_hostname, sizeof(source_hostname));
            if (!cached_dns_hostname(pending.flow.destination, time(NULL), destination_hostname, sizeof(destination_hostname))) {
                cached_hostname(pending.flow.destination, destination_hostname, sizeof(destination_hostname));
            }
        }
        write_flow_log(&pending.flow, "FLOW", pending.end_reason, source_hostname, destination_hostname);
    }
}

static void start_reverse_dns_workers(void) {
    for (size_t index = 0; index < REVERSE_DNS_WORKER_COUNT; index++) {
        if (pthread_create(&reverse_dns_threads[index], NULL, reverse_dns_worker, NULL) == 0) reverse_dns_thread_count++;
    }
    if (reverse_dns_thread_count > 0) log_message("INFO", "Reverse DNS lookup workers started: %zu", reverse_dns_thread_count);
}

static void stop_reverse_dns_workers(void) {
    pthread_mutex_lock(&reverse_dns_mutex);
    reverse_dns_stopping = 1;
    pthread_cond_broadcast(&reverse_dns_condition);
    pthread_mutex_unlock(&reverse_dns_mutex);
    for (size_t index = 0; index < reverse_dns_thread_count; index++) pthread_join(reverse_dns_threads[index], NULL);
    reverse_dns_thread_count = 0;
}

static void write_live_flow(const flow_entry *flow, time_t now) {
    char source_hostname[NI_MAXHOST] = {0};
    char destination_hostname[NI_MAXHOST] = {0};
    cached_hostname(flow->source, source_hostname, sizeof(source_hostname));
    if (!cached_dns_hostname(flow->destination, now, destination_hostname, sizeof(destination_hostname))) {
        cached_hostname(flow->destination, destination_hostname, sizeof(destination_hostname));
    }
    write_flow_log(flow, "LIVE", "active", source_hostname, destination_hostname);
}

static void log_flow(const flow_entry *flow, const char *end_reason) {
    if (reverse_dns_thread_count > 0 && flow->last_live_logged == 0 && strcmp(end_reason, "tcp_fin_rst") == 0) {
        write_live_flow(flow, time(NULL));
    }
    pthread_mutex_lock(&reverse_dns_mutex);
    if (reverse_dns_thread_count == 0 || reverse_dns_stopping || pending_flow_log_count == PENDING_FLOW_LOG_CAPACITY) {
        pthread_mutex_unlock(&reverse_dns_mutex);
        write_flow_log(flow, "FLOW", end_reason, "", "");
        return;
    }
    pending_flow_log *pending = &pending_flow_logs[pending_flow_log_tail];
    pending->flow = *flow;
    pending->flow.next = NULL;
    snprintf(pending->end_reason, sizeof(pending->end_reason), "%s", end_reason);
    pending_flow_log_tail = (pending_flow_log_tail + 1) % PENDING_FLOW_LOG_CAPACITY;
    pending_flow_log_count++;
    pthread_cond_signal(&reverse_dns_condition);
    pthread_mutex_unlock(&reverse_dns_mutex);
}

static int recent_terminal_packet(const char *interface_name, const char *source, unsigned source_port, const char *destination, unsigned destination_port, const char *protocol, time_t now, int starts_new_flow) {
    for (size_t index = 0; index < RECENT_CLOSED_FLOW_CAPACITY; index++) {
        recent_closed_flow *closed = &recent_closed_flows[index];
        if (closed->closed_at == 0 || strcmp(closed->interface_name, interface_name) != 0 || strcmp(closed->source, source) != 0 || closed->source_port != source_port || strcmp(closed->destination, destination) != 0 || closed->destination_port != destination_port || strcmp(closed->protocol, protocol) != 0) continue;
        if (now >= closed->closed_at && now - closed->closed_at <= closed_flow_suppression_seconds && !starts_new_flow) return 1;
        memset(closed, 0, sizeof(*closed));
        return 0;
    }
    return 0;
}

static void remember_closed_flow(const char *interface_name, const char *source, unsigned source_port, const char *destination, unsigned destination_port, const char *protocol, time_t now) {
    recent_closed_flow *closed = &recent_closed_flows[recent_closed_flow_cursor++ % RECENT_CLOSED_FLOW_CAPACITY];
    snprintf(closed->interface_name, sizeof(closed->interface_name), "%s", interface_name);
    snprintf(closed->source, sizeof(closed->source), "%s", source);
    snprintf(closed->destination, sizeof(closed->destination), "%s", destination);
    snprintf(closed->protocol, sizeof(closed->protocol), "%s", protocol);
    closed->source_port = source_port;
    closed->destination_port = destination_port;
    closed->closed_at = now;
}

static void flush_idle_flows(time_t now, int flush_all) {
    pthread_mutex_lock(&flow_mutex);
    flow_entry **cursor = &flows;
    while (*cursor != NULL) {
        flow_entry *flow = *cursor;
        if (flush_all || now - flow->last_seen >= flow_idle_seconds) {
            *cursor = flow->next;
            flow_count--;
            log_flow(flow, flush_all ? "shutdown" : "idle");
            free(flow);
        } else {
            cursor = &flow->next;
        }
    }
    pthread_mutex_unlock(&flow_mutex);
}

static void flush_live_flows(time_t now) {
    pthread_mutex_lock(&flow_mutex);
    if (flow_count == 0) {
        pthread_mutex_unlock(&flow_mutex);
        return;
    }
    flow_entry *snapshots = calloc(flow_count, sizeof(flow_entry));
    if (snapshots == NULL) {
        pthread_mutex_unlock(&flow_mutex);
        return;
    }
    size_t snapshot_count = 0;
    for (flow_entry *flow = flows; flow != NULL; flow = flow->next) {
        if (flow->packet_count == flow->last_live_packet_count || (flow->last_live_logged != 0 && now - flow->last_live_logged < live_flow_update_seconds)) continue;
        snapshots[snapshot_count] = *flow;
        snapshots[snapshot_count].next = NULL;
        snapshot_count++;
        flow->last_live_packet_count = flow->packet_count;
        flow->last_live_logged = now;
    }
    pthread_mutex_unlock(&flow_mutex);
    for (size_t index = 0; index < snapshot_count; index++) write_live_flow(&snapshots[index], now);
    free(snapshots);
}

static void sanitize_log_name(char *name) {
    for (; *name != '\0'; name++) {
        if ((unsigned char)*name < 32 || *name == '"' || *name == '\\') *name = '_';
    }
}

static void app_name_from_path(const char *path, char *name, size_t size) {
    if (size == 0) return;
    name[0] = '\0';
    const char *end = strstr(path, ".app/Contents/");
    if (end == NULL) return;
    const char *start = end;
    while (start > path && start[-1] != '/') start--;
    size_t length = (size_t)(end - start);
    if (length >= size) return;
    memcpy(name, start, length);
    name[length] = '\0';
    sanitize_log_name(name);
}

static void set_flow_owner(flow_entry *flow, pid_t process_id, const char *process_name) {
    flow->process_id = process_id;
    snprintf(flow->process_name, sizeof(flow->process_name), "%s", process_name == NULL ? "unknown" : process_name);
    sanitize_log_name(flow->process_name);
    char path[PROC_PIDPATHINFO_MAXSIZE];
    if (process_id > 0 && proc_pidpath(process_id, path, sizeof(path)) > 0) {
        app_name_from_path(path, flow->app_name, sizeof(flow->app_name));
    }
}

static void update_flow(const char *interface_name, const char *source, unsigned source_port, const char *destination, unsigned destination_port, const char *protocol, size_t bytes, time_t now, int flow_flags, pid_t process_id, const char *process_name) {
    int closes_flow = (flow_flags & 1) != 0;
    int starts_new_flow = (flow_flags & 2) != 0;
    pthread_mutex_lock(&flow_mutex);
    if (recent_terminal_packet(interface_name, source, source_port, destination, destination_port, protocol, now, starts_new_flow)) {
        pthread_mutex_unlock(&flow_mutex);
        return;
    }
    flow_entry **cursor = &flows;
    while (*cursor != NULL) {
        flow_entry *flow = *cursor;
        if (strcmp(flow->interface_name, interface_name) == 0 && strcmp(flow->source, source) == 0 && flow->source_port == source_port && strcmp(flow->destination, destination) == 0 && flow->destination_port == destination_port && strcmp(flow->protocol, protocol) == 0 && (flow->process_id == process_id || flow->process_id == 0 || process_id == 0)) {
            if (flow->process_id == 0 && process_id > 0) {
                set_flow_owner(flow, process_id, process_name);
            }
            flow->packet_count++;
            flow->captured_bytes += bytes;
            flow->last_seen = now;
            if (closes_flow) {
                remember_closed_flow(interface_name, source, source_port, destination, destination_port, protocol, now);
                *cursor = flow->next;
                flow_count--;
                log_flow(flow, "tcp_fin_rst");
                free(flow);
            }
            pthread_mutex_unlock(&flow_mutex);
            return;
        }
        cursor = &flow->next;
    }
    if (flow_count >= max_flow_count && !closes_flow) {
        pthread_mutex_unlock(&flow_mutex);
        return;
    }
    flow_entry *flow = calloc(1, sizeof(flow_entry));
    if (flow != NULL) {
        snprintf(flow->interface_name, sizeof(flow->interface_name), "%s", interface_name);
        snprintf(flow->source, sizeof(flow->source), "%s", source);
        snprintf(flow->destination, sizeof(flow->destination), "%s", destination);
        snprintf(flow->protocol, sizeof(flow->protocol), "%s", protocol);
        set_flow_owner(flow, process_id, process_name);
        flow->source_port = source_port;
        flow->destination_port = destination_port;
        flow->flow_id = ((uint64_t)flow_session_id << 32) | (next_flow_id++ & UINT32_MAX);
        flow->packet_count = 1;
        flow->captured_bytes = bytes;
        flow->first_seen = now;
        flow->last_seen = now;
        if (closes_flow) {
            remember_closed_flow(interface_name, source, source_port, destination, destination_port, protocol, now);
            log_flow(flow, "tcp_fin_rst");
            free(flow);
        } else {
            flow->next = flows;
            flows = flow;
            flow_count++;
        }
    }
    pthread_mutex_unlock(&flow_mutex);
}

static void print_transport(const uint8_t *packet, size_t captured_length, size_t wire_length, size_t offset, int version, const capture_context *context, time_t timestamp) {
    if (captured_length < offset) return;
    char source[INET6_ADDRSTRLEN] = "?";
    char destination[INET6_ADDRSTRLEN] = "?";
    int protocol = 0;
    size_t transport_offset = offset;
    int address_family = version == 4 ? AF_INET : AF_INET6;
    size_t protocol_offset = version == 4 ? 9 : 6;
    if (version == 4) {
        if (captured_length < offset + 20) return;
        size_t header_length = (packet[offset] & 0x0f) * 4;
        if (header_length < 20 || captured_length < offset + header_length) return;
        transport_offset += header_length;
        inet_ntop(address_family, packet + offset + 12, source, sizeof(source));
        inet_ntop(address_family, packet + offset + 16, destination, sizeof(destination));
        protocol = packet[offset + protocol_offset];
    } else {
        if (captured_length < offset + 40) return;
        transport_offset += 40;
        inet_ntop(address_family, packet + offset + 8, source, sizeof(source));
        inet_ntop(address_family, packet + offset + 24, destination, sizeof(destination));
        protocol = packet[offset + protocol_offset];
        unsigned int extension_count = 0;
        while (protocol == 0 || protocol == 43 || protocol == 60 || protocol == 44 || protocol == 51 || protocol == 135 || protocol == 139 || protocol == 140) {
            if (extension_count++ == 8 || captured_length < transport_offset + 2) return;
            int next_protocol = packet[transport_offset];
            size_t extension_length = protocol == 44 ? 8 : protocol == 51 ? ((size_t)packet[transport_offset + 1] + 2) * 4 : ((size_t)packet[transport_offset + 1] + 1) * 8;
            if (extension_length < 8 || captured_length < transport_offset + extension_length) return;
            transport_offset += extension_length;
            protocol = next_protocol;
        }
    }
    char unknown_protocol[16];
    const char *protocol_name = NULL;
    if (protocol == IPPROTO_TCP) protocol_name = "TCP";
    else if (protocol == IPPROTO_UDP) protocol_name = "UDP";
    else if (protocol == IPPROTO_ICMP) protocol_name = "ICMP";
    else if (protocol == IPPROTO_ICMPV6) protocol_name = "ICMPv6";
    else {
        snprintf(unknown_protocol, sizeof(unknown_protocol), "IP-%d", protocol);
        protocol_name = unknown_protocol;
    }
    unsigned source_port = 0;
    unsigned destination_port = 0;
    if ((protocol == IPPROTO_TCP || protocol == IPPROTO_UDP) && captured_length >= transport_offset + 4) {
        source_port = ((unsigned)packet[transport_offset] << 8) | packet[transport_offset + 1];
        destination_port = ((unsigned)packet[transport_offset + 2] << 8) | packet[transport_offset + 3];
    }
    int flow_flags = 0;
    if (protocol == IPPROTO_TCP && captured_length >= transport_offset + 14) {
        uint8_t tcp_flags = packet[transport_offset + 13];
        if ((tcp_flags & 0x05) != 0) flow_flags |= 1;
        if ((tcp_flags & 0x12) == 0x02) flow_flags |= 2;
    }
    pid_t process_id = context->process_id;
    char resolved_process_name[64];
    const char *process_name = context->process_name;
    if (process_id == 0 && (protocol == IPPROTO_TCP || protocol == IPPROTO_UDP)) {
        resolve_socket_owner(protocol, source, source_port, destination, destination_port, &process_id, resolved_process_name, sizeof(resolved_process_name));
        process_name = resolved_process_name;
    }
    update_flow(context->interface_name, source, source_port, destination, destination_port, protocol_name, wire_length, timestamp, flow_flags, process_id, process_name);
}

static int supported_link_type(int link_type) {
    return link_type == DLT_EN10MB || link_type == DLT_RAW || link_type == DLT_NULL || link_type == DLT_LOOP || link_type == DLT_IPV4 || link_type == DLT_IPV6;
}

typedef struct {
    size_t header_length;
    int inner_link_type;
    uint32_t flags;
    pid_t process_id;
    char process_name[64];
    char interface_name[IFNAMSIZ];
} pktap_metadata;

static uint32_t read_u32(const uint8_t *bytes) {
    uint32_t value;
    memcpy(&value, bytes, sizeof(value));
    return value;
}

static uint16_t read_u16(const uint8_t *bytes) {
    uint16_t value;
    memcpy(&value, bytes, sizeof(value));
    return value;
}

static uint32_t read_u32_network(const uint8_t *bytes) {
    return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) | ((uint32_t)bytes[2] << 8) | bytes[3];
}

static int dns_read_name(const uint8_t *message, size_t message_length, size_t *offset, char *name, size_t name_size) {
    size_t position = *offset;
    size_t consumed = 0;
    size_t output_length = 0;
    unsigned int jumps = 0;
    int jumped = 0;
    while (position < message_length && jumps++ < 128) {
        uint8_t label_length = message[position];
        if ((label_length & 0xc0) == 0xc0) {
            if (position + 1 >= message_length) return 0;
            size_t pointer = ((size_t)(label_length & 0x3f) << 8) | message[position + 1];
            if (pointer >= message_length) return 0;
            if (!jumped) consumed += 2;
            position = pointer;
            jumped = 1;
            continue;
        }
        if ((label_length & 0xc0) != 0) return 0;
        position++;
        if (!jumped) consumed++;
        if (label_length == 0) {
            if (output_length == 0) return 0;
            name[output_length] = '\0';
            *offset += consumed;
            return 1;
        }
        if (label_length > 63 || position + label_length > message_length) return 0;
        size_t extra = label_length + (output_length == 0 ? 0 : 1);
        if (output_length + extra >= name_size) return 0;
        if (output_length > 0) name[output_length++] = '.';
        for (size_t index = 0; index < label_length; index++) {
            unsigned char character = message[position + index];
            if (character <= 32 || character >= 127 || character == '\"' || character == '\\') return 0;
            name[output_length++] = (char)tolower(character);
        }
        position += label_length;
        if (!jumped) consumed += label_length;
    }
    return 0;
}

static size_t parse_dns_response(const uint8_t *message, size_t message_length, time_t now) {
    if (message_length < 12 || (message[2] & 0x80) == 0) return 0;
    size_t question_count = ((size_t)message[4] << 8) | message[5];
    size_t answer_count = ((size_t)message[6] << 8) | message[7];
    size_t authority_count = ((size_t)message[8] << 8) | message[9];
    size_t additional_count = ((size_t)message[10] << 8) | message[11];
    if (question_count > 32 || answer_count + authority_count + additional_count > 4096) return 0;
    char query_names[32][NI_MAXHOST] = {{0}};
    size_t offset = 12;
    for (size_t index = 0; index < question_count; index++) {
        if (!dns_read_name(message, message_length, &offset, query_names[index], sizeof(query_names[index])) || message_length - offset < 4) return 0;
        offset += 4;
    }
    size_t records = answer_count;
    size_t mappings = 0;
    for (size_t index = 0; index < records; index++) {
        char record_name[NI_MAXHOST] = {0};
        if (!dns_read_name(message, message_length, &offset, record_name, sizeof(record_name)) || message_length - offset < 10) return mappings;
        uint16_t type = ((uint16_t)message[offset] << 8) | message[offset + 1];
        uint16_t record_class = ((uint16_t)message[offset + 2] << 8) | message[offset + 3];
        uint32_t ttl = read_u32_network(message + offset + 4);
        uint16_t data_length = ((uint16_t)message[offset + 8] << 8) | message[offset + 9];
        offset += 10;
        if (message_length - offset < data_length) return mappings;
        if (record_class == 1 && type == 1 && data_length == 4) {
            char address[INET_ADDRSTRLEN] = {0};
            if (inet_ntop(AF_INET, message + offset, address, sizeof(address)) != NULL) {
                mappings += (size_t)cache_dns_hostname(address, record_name, ttl, now);
                for (size_t question = 0; question < question_count; question++) {
                    if (query_names[question][0] != '\0' && strcmp(query_names[question], record_name) != 0) {
                        mappings += (size_t)cache_dns_hostname(address, query_names[question], ttl, now);
                    }
                }
            }
        } else if (record_class == 1 && type == 28 && data_length == 16) {
            char address[INET6_ADDRSTRLEN] = {0};
            if (inet_ntop(AF_INET6, message + offset, address, sizeof(address)) != NULL) {
                mappings += (size_t)cache_dns_hostname(address, record_name, ttl, now);
                for (size_t question = 0; question < question_count; question++) {
                    if (query_names[question][0] != '\0' && strcmp(query_names[question], record_name) != 0) {
                        mappings += (size_t)cache_dns_hostname(address, query_names[question], ttl, now);
                    }
                }
            }
        }
        offset += data_length;
    }
    return mappings;
}

static void parse_dns_transport(const uint8_t *packet, size_t captured_length, size_t offset, int version, time_t timestamp) {
    int protocol;
    size_t transport_offset;
    if (version == 4) {
        if (captured_length < offset + 20) return;
        size_t header_length = (packet[offset] & 0x0f) * 4;
        if (header_length < 20 || captured_length < offset + header_length) return;
        protocol = packet[offset + 9];
        transport_offset = offset + header_length;
    } else {
        if (captured_length < offset + 40) return;
        protocol = packet[offset + 6];
        transport_offset = offset + 40;
        unsigned int extension_count = 0;
        while (protocol == 0 || protocol == 43 || protocol == 60 || protocol == 44 || protocol == 51 || protocol == 135 || protocol == 139 || protocol == 140) {
            if (extension_count++ == 8 || captured_length < transport_offset + 2) return;
            int next_protocol = packet[transport_offset];
            size_t extension_length = protocol == 44 ? 8 : protocol == 51 ? ((size_t)packet[transport_offset + 1] + 2) * 4 : ((size_t)packet[transport_offset + 1] + 1) * 8;
            if (extension_length < 8 || captured_length < transport_offset + extension_length) return;
            transport_offset += extension_length;
            protocol = next_protocol;
        }
    }
    if (protocol != IPPROTO_UDP && protocol != IPPROTO_TCP) return;
    size_t minimum_header = protocol == IPPROTO_UDP ? 8 : 20;
    if (captured_length < transport_offset + minimum_header) return;
    unsigned source_port = ((unsigned)packet[transport_offset] << 8) | packet[transport_offset + 1];
    if (source_port != 53 && source_port != 5353) return;
    size_t payload_offset = transport_offset + minimum_header;
    if (protocol == IPPROTO_TCP) {
        size_t header_length = (packet[transport_offset + 12] >> 4) * 4;
        if (header_length < 20 || captured_length < transport_offset + header_length + 2) return;
        payload_offset = transport_offset + header_length;
        size_t dns_length = ((size_t)packet[payload_offset] << 8) | packet[payload_offset + 1];
        payload_offset += 2;
        if (captured_length < payload_offset + dns_length) return;
        parse_dns_response(packet + payload_offset, dns_length, timestamp);
    } else {
        if (captured_length < transport_offset + 8) return;
        size_t udp_length = ((size_t)packet[transport_offset + 4] << 8) | packet[transport_offset + 5];
        if (udp_length < 8 || captured_length < transport_offset + udp_length) return;
        parse_dns_response(packet + payload_offset, udp_length - 8, timestamp);
    }
}

static void dns_packet_callback(unsigned char *user_data, const struct pcap_pkthdr *header, const unsigned char *packet) {
    capture_context *context = (capture_context *)user_data;
    size_t offset = 0;
    uint16_t ether_type = 0;
    if (context->link_type == DLT_EN10MB) {
        if (header->caplen < 14) return;
        ether_type = ((uint16_t)packet[12] << 8) | packet[13];
        offset = 14;
        while (ether_type == 0x8100 || ether_type == 0x88a8) {
            if (header->caplen < offset + 4) return;
            ether_type = ((uint16_t)packet[offset + 2] << 8) | packet[offset + 3];
            offset += 4;
        }
        if (ether_type == 0x0800) parse_dns_transport(packet, header->caplen, offset, 4, header->ts.tv_sec);
        if (ether_type == 0x86dd) parse_dns_transport(packet, header->caplen, offset, 6, header->ts.tv_sec);
    } else if (context->link_type == DLT_RAW) {
        if (header->caplen > 0) parse_dns_transport(packet, header->caplen, 0, (packet[0] >> 4) == 4 ? 4 : 6, header->ts.tv_sec);
    } else if (context->link_type == DLT_IPV4) {
        parse_dns_transport(packet, header->caplen, 0, 4, header->ts.tv_sec);
    } else if (context->link_type == DLT_IPV6) {
        parse_dns_transport(packet, header->caplen, 0, 6, header->ts.tv_sec);
    } else if (context->link_type == DLT_NULL || context->link_type == DLT_LOOP) {
        if (header->caplen < 4) return;
        uint32_t family = 0;
        memcpy(&family, packet, sizeof(family));
        offset = 4;
        if (family == AF_INET || family == htonl(AF_INET)) parse_dns_transport(packet, header->caplen, offset, 4, header->ts.tv_sec);
        if (family == AF_INET6 || family == htonl(AF_INET6)) parse_dns_transport(packet, header->caplen, offset, 6, header->ts.tv_sec);
    }
}

static void copy_pktap_string(char *destination, size_t destination_size, const uint8_t *packet, size_t packet_length, size_t offset, size_t field_size) {
    if (destination_size == 0 || offset >= packet_length) return;
    size_t available = packet_length - offset;
    size_t length = field_size < available ? field_size : available;
    if (length >= destination_size) length = destination_size - 1;
    memcpy(destination, packet + offset, length);
    destination[length] = '\0';
}

static int parse_pktap_metadata(const uint8_t *packet, size_t captured_length, pktap_metadata *metadata) {
    if (captured_length < 40) return 0;
    memset(metadata, 0, sizeof(*metadata));
    uint32_t flags = read_u32(packet + 36);
    metadata->flags = flags;
    if ((flags & 0x00080000) != 0) {
        metadata->header_length = packet[0];
        if (metadata->header_length < 40 || metadata->header_length > captured_length) return 0;
        metadata->inner_link_type = read_u16(packet + 6);
        memcpy(&metadata->process_id, packet + 28, sizeof(metadata->process_id));
        if (packet[4] != 0) copy_pktap_string(metadata->process_name, sizeof(metadata->process_name), packet, metadata->header_length, packet[4], metadata->header_length - packet[4]);
        if (packet[3] != 0) copy_pktap_string(metadata->interface_name, sizeof(metadata->interface_name), packet, metadata->header_length, packet[3], metadata->header_length - packet[3]);
    } else {
        metadata->header_length = read_u32(packet);
        if (metadata->header_length < 73 || metadata->header_length > captured_length || read_u32(packet + 4) != 1) return 0;
        metadata->inner_link_type = (int)read_u32(packet + 8);
        memcpy(&metadata->process_id, packet + 52, sizeof(metadata->process_id));
        copy_pktap_string(metadata->process_name, sizeof(metadata->process_name), packet, metadata->header_length, 56, 17);
        copy_pktap_string(metadata->interface_name, sizeof(metadata->interface_name), packet, metadata->header_length, 12, 24);
    }
    return 1;
}

static void packet_callback(unsigned char *user_data, const struct pcap_pkthdr *header, const unsigned char *packet) {
    capture_context *context = (capture_context *)user_data;
    if (context->link_type == DLT_PKTAP) {
        pktap_metadata metadata;
        if (!parse_pktap_metadata(packet, header->caplen, &metadata)) return;
        if (!supported_link_type(metadata.inner_link_type) || header->len < metadata.header_length) return;
        capture_context inner_context = {
            .interface_name = metadata.interface_name[0] == '\0' ? context->interface_name : metadata.interface_name,
            .link_type = metadata.inner_link_type,
            .process_id = metadata.process_id > 0 ? metadata.process_id : 0,
            .process_name = metadata.process_id > 0 && metadata.process_name[0] != '\0' ? metadata.process_name : "unknown"
        };
        struct pcap_pkthdr inner_header = *header;
        inner_header.caplen -= (bpf_u_int32)metadata.header_length;
        inner_header.len -= (bpf_u_int32)metadata.header_length;
        if ((metadata.flags & 0x00000001) != 0) {
            packet_callback((unsigned char *)&inner_context, &inner_header, packet + metadata.header_length);
        } else if ((metadata.flags & 0x00000002) != 0) {
            dns_packet_callback((unsigned char *)&inner_context, &inner_header, packet + metadata.header_length);
        }
        return;
    }
    size_t offset = 0;
    uint16_t ether_type = 0;
    if (context->link_type == DLT_EN10MB) {
        if (header->caplen < 14) return;
        ether_type = ((uint16_t)packet[12] << 8) | packet[13];
        offset = 14;
        while (ether_type == 0x8100 || ether_type == 0x88a8) {
            if (header->caplen < offset + 4) return;
            ether_type = ((uint16_t)packet[offset + 2] << 8) | packet[offset + 3];
            offset += 4;
        }
        if (ether_type == 0x0800) print_transport(packet, header->caplen, header->len, offset, 4, context, header->ts.tv_sec);
        if (ether_type == 0x86dd) print_transport(packet, header->caplen, header->len, offset, 6, context, header->ts.tv_sec);
    } else if (context->link_type == DLT_RAW) {
        if (header->caplen < 1) return;
        print_transport(packet, header->caplen, header->len, 0, (packet[0] >> 4) == 4 ? 4 : 6, context, header->ts.tv_sec);
    } else if (context->link_type == DLT_IPV4) {
        print_transport(packet, header->caplen, header->len, 0, 4, context, header->ts.tv_sec);
    } else if (context->link_type == DLT_IPV6) {
        print_transport(packet, header->caplen, header->len, 0, 6, context, header->ts.tv_sec);
    } else if (context->link_type == DLT_NULL || context->link_type == DLT_LOOP) {
        if (header->caplen < 4) return;
        uint32_t family = 0;
        memcpy(&family, packet, sizeof(family));
        offset = 4;
        if (family == AF_INET || family == htonl(AF_INET)) print_transport(packet, header->caplen, header->len, offset, 4, context, header->ts.tv_sec);
        if (family == AF_INET6 || family == htonl(AF_INET6)) print_transport(packet, header->caplen, header->len, offset, 6, context, header->ts.tv_sec);
    }
}

static int dispatch_outgoing(pcap_t *capture, capture_context *context) {
    return pcap_dispatch(capture, -1, packet_callback, (unsigned char *)context);
}

static pcap_t *open_dns_capture(const char *interface_name) {
    char error_buffer[PCAP_ERRBUF_SIZE] = {0};
    pcap_t *capture = pcap_create(interface_name, error_buffer);
    if (capture == NULL) {
        log_message("WARN", "%s: DNS answer capture unavailable: %s", interface_name, error_buffer);
        return NULL;
    }
    pcap_set_snaplen(capture, 65535);
    pcap_set_promisc(capture, 0);
    pcap_set_timeout(capture, 500);
    int result = pcap_activate(capture);
    if (result < 0 || pcap_setdirection(capture, PCAP_D_IN) != 0) {
        log_message("WARN", "%s: inbound DNS answer capture unavailable: %s", interface_name, pcap_geterr(capture));
        pcap_close(capture);
        return NULL;
    }
    int link_type = pcap_datalink(capture);
    if (!supported_link_type(link_type)) {
        log_message("WARN", "%s: inbound DNS capture uses unsupported DLT %d", interface_name, link_type);
        pcap_close(capture);
        return NULL;
    }
    struct bpf_program filter;
    if (pcap_compile(capture, &filter, DNS_ANSWER_FILTER, 1, PCAP_NETMASK_UNKNOWN) != 0) {
        log_message("WARN", "%s: cannot compile inbound DNS filter: %s", interface_name, pcap_geterr(capture));
        pcap_close(capture);
        return NULL;
    }
    result = pcap_setfilter(capture, &filter);
    pcap_freecode(&filter);
    if (result != 0) {
        log_message("WARN", "%s: cannot install inbound DNS filter: %s", interface_name, pcap_geterr(capture));
        pcap_close(capture);
        return NULL;
    }
    if (pcap_setnonblock(capture, 1, error_buffer) < 0) {
        log_message("WARN", "%s: disabling DNS capture because nonblocking reads are unavailable: %s", interface_name, error_buffer);
        pcap_close(capture);
        return NULL;
    }
    log_message("INFO", "Watching inbound DNS answers on %s (DLT %d, nonblocking)", interface_name, link_type);
    return capture;
}

static void *capture_interface(void *argument) {
    interface_argument *interface = (interface_argument *)argument;
    char error_buffer[PCAP_ERRBUF_SIZE] = {0};
    pcap_t *capture = pcap_create(interface->interface_name, error_buffer);
    if (capture == NULL) {
        log_message("ERROR", "%s: %s", interface->interface_name, error_buffer);
        return NULL;
    }
    pcap_set_snaplen(capture, 65535);
    pcap_set_promisc(capture, 0);
    pcap_set_timeout(capture, 500);
    int result = pcap_activate(capture);
    if (result < 0) {
        log_message("ERROR", "%s: %s", interface->interface_name, pcap_geterr(capture));
        pcap_close(capture);
        return NULL;
    }
    if (pcap_setdirection(capture, PCAP_D_OUT) != 0) {
        log_message("ERROR", "%s: outgoing-only capture unavailable: %s", interface->interface_name, pcap_geterr(capture));
        pcap_close(capture);
        return NULL;
    }
    int link_type = pcap_datalink(capture);
    if (!supported_link_type(link_type)) {
        log_message("WARN", "%s uses unsupported link type DLT %d; packets on this interface will not be summarized", interface->interface_name, link_type);
        pcap_close(capture);
        return NULL;
    }
    __sync_fetch_and_add(&opened, 1);
    log_message("INFO", "Capturing outgoing packets on %s (DLT %d)", interface->interface_name, link_type);
    capture_context context = { .interface_name = interface->interface_name, .link_type = link_type, .process_id = 0, .process_name = "unknown" };
    pcap_t *dns_capture = open_dns_capture(interface->interface_name);
    int dns_link_type = dns_capture == NULL ? 0 : pcap_datalink(dns_capture);
    capture_context dns_context = { .interface_name = interface->interface_name, .link_type = dns_link_type, .process_id = 0, .process_name = "unknown" };
    uint64_t captured_packets = 0;
    while (running) {
        result = dispatch_outgoing(capture, &context);
        if (result > 0) captured_packets += (uint64_t)result;
        if (dns_capture != NULL && pcap_dispatch(dns_capture, -1, dns_packet_callback, (unsigned char *)&dns_context) == PCAP_ERROR) {
            log_message("WARN", "%s: inbound DNS capture stopped: %s", interface->interface_name, pcap_geterr(dns_capture));
            pcap_close(dns_capture);
            dns_capture = NULL;
        }
        time_t now = time(NULL);
        flush_idle_flows(now, 0);
        flush_live_flows(now);
        if (result == PCAP_ERROR) {
            log_message("ERROR", "%s: %s", interface->interface_name, pcap_geterr(capture));
            break;
        }
    }
    log_message("INFO", "Capture summary on %s: packets=%llu", interface->interface_name, (unsigned long long)captured_packets);
    if (dns_capture != NULL) pcap_close(dns_capture);
    pcap_close(capture);
    return NULL;
}

static pcap_t *open_pktap_capture(void) {
    char error_buffer[PCAP_ERRBUF_SIZE] = {0};
    pcap_t *capture = pcap_create("pktap,all", error_buffer);
    if (capture == NULL) {
        log_message("WARN", "PKTAP capture unavailable: %s", error_buffer);
        return NULL;
    }
    pcap_set_snaplen(capture, 65535);
    pcap_set_promisc(capture, 0);
    pcap_set_timeout(capture, 500);
    int result = pcap_activate(capture);
    if (result < 0) {
        log_message("WARN", "PKTAP capture unavailable: %s", pcap_geterr(capture));
        pcap_close(capture);
        return NULL;
    }
    int link_type = pcap_datalink(capture);
    if (link_type != DLT_PKTAP) {
        int *link_types = NULL;
        int link_type_count = pcap_list_datalinks(capture, &link_types);
        if (link_type_count > 0) {
            for (int index = 0; index < link_type_count; index++) {
                log_message("DEBUG", "pktap,all offers DLT %d", link_types[index]);
                if (link_types[index] == DLT_PKTAP && pcap_set_datalink(capture, DLT_PKTAP) == 0) link_type = DLT_PKTAP;
            }
            pcap_free_datalinks(link_types);
        }
    }
    if (link_type != DLT_PKTAP) {
        log_message("WARN", "PKTAP capture returned DLT %d without an available DLT_PKTAP format", link_type);
        pcap_close(capture);
        return NULL;
    }
    log_message("INFO", "Using PKTAP on pktap,all (DLT %d); keeping outgoing flows and reading inbound DNS answers", link_type);
    return capture;
}

int main(int argc, char **argv) {
    struct passwd *user;
    if (argc == 3 && strcmp(argv[1], "--viewer") == 0) {
        uid_t uid;
        pthread_t watcher;
        if (monitor_viewer(argv[2], &uid, &watcher) < 0) {
            fprintf(stderr, "Could not attach to the NetCop viewer\n");
            return 1;
        }
        pthread_detach(watcher);
        user = getpwuid(uid);
    } else if (argc == 1) {
        const char *sudo_user = getenv("SUDO_USER");
        user = sudo_user == NULL ? NULL : getpwnam(sudo_user);
        if (user == NULL) user = getpwuid(getuid());
    } else {
        fprintf(stderr, "Usage: netcop [--viewer PID]\n");
        return 1;
    }
    flow_session_id = arc4random();
    int result = initialize_log(user);
    if (result != 0) {
        fprintf(stderr, "%s\n", result > 0 ? "NetCop capture is already running" : "Could not open NetCop log under the user's Library/Logs directory");
        return 1;
    }
    log_message("INFO", "NetCop capture starting; log=%s", log_path);
    start_reverse_dns_workers();
    signal(SIGINT, stop_capture);
    signal(SIGTERM, stop_capture);
    pcap_t *pktap_capture = open_pktap_capture();
    if (pktap_capture != NULL) {
        opened = 1;
        capture_context context = { .interface_name = "pktap", .link_type = DLT_PKTAP, .process_id = 0, .process_name = "unknown" };
        int result = 0;
        while (running) {
            result = dispatch_outgoing(pktap_capture, &context);
            time_t now = time(NULL);
            flush_idle_flows(now, 0);
            flush_live_flows(now);
            if (result == PCAP_ERROR) {
                log_message("ERROR", "PKTAP capture failed: %s", pcap_geterr(pktap_capture));
                break;
            }
        }
        pcap_close(pktap_capture);
        if (!running) {
            flush_idle_flows(time(NULL), 1);
            stop_reverse_dns_workers();
            log_message("INFO", "NetCop capture stopped");
            if (log_file != NULL) fclose(log_file);
            return 0;
        }
        opened = 0;
        log_message("WARN", "Falling back to per-interface capture");
    }
    char error_buffer[PCAP_ERRBUF_SIZE] = {0};
    pcap_if_t *devices = NULL;
    if (pcap_findalldevs(&devices, error_buffer) == -1) {
        log_message("ERROR", "Cannot enumerate capture interfaces: %s", error_buffer);
        stop_reverse_dns_workers();
        return 1;
    }
    size_t device_count = 0;
    for (pcap_if_t *device = devices; device != NULL; device = device->next) device_count++;
    pthread_t *threads = calloc(device_count, sizeof(pthread_t));
    interface_argument *arguments = calloc(device_count, sizeof(interface_argument));
    if (threads == NULL || arguments == NULL) {
        log_message("ERROR", "Cannot allocate interface list");
        pcap_freealldevs(devices);
        free(threads);
        free(arguments);
        stop_reverse_dns_workers();
        return 1;
    }
    pthread_t owner_thread;
    int owner_thread_started = pthread_create(&owner_thread, NULL, socket_owner_refresh_thread, NULL) == 0;
    if (!owner_thread_started) {
        log_message("WARN", "Could not start socket attribution refresh thread");
        size_t owner_count = refresh_socket_owners();
        log_message("INFO", "Socket attribution cache initialized with %zu TCP/UDP sockets", owner_count);
    }
    size_t thread_count = 0;
    for (pcap_if_t *device = devices; device != NULL; device = device->next) {
        if ((device->flags & PCAP_IF_UP) == 0 || (device->flags & PCAP_IF_LOOPBACK) != 0) continue;
        arguments[thread_count].interface_name = device->name;
        if (pthread_create(&threads[thread_count], NULL, capture_interface, &arguments[thread_count]) != 0) {
            log_message("ERROR", "Cannot start capture thread for %s", device->name);
            continue;
        }
        thread_count++;
    }
    for (size_t index = 0; index < thread_count; index++) pthread_join(threads[index], NULL);
    running = 0;
    if (owner_thread_started) pthread_join(owner_thread, NULL);
    flush_idle_flows(time(NULL), 1);
    stop_reverse_dns_workers();
    pcap_freealldevs(devices);
    free(arguments);
    free(threads);
    if (opened == 0) {
        log_message("ERROR", "No interfaces supported outgoing-only packet capture. Try running with sudo.");
        if (log_file != NULL) fclose(log_file);
        return 1;
    }
    log_message("INFO", "NetCop capture stopped");
    if (log_file != NULL) fclose(log_file);
    return 0;
}
