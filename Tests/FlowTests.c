#define main netcop_capture_main
#include "../NetCop/main.c"
#undef main

#include <assert.h>
#include <sys/socket.h>
#include <sys/wait.h>

static void test_viewer_lifetime(void) {
    uid_t uid;
    pthread_t watcher;
    assert(monitor_viewer("0", &uid, &watcher) < 0);
    int lifetime[2];
    assert(pipe(lifetime) == 0);
    pid_t viewer = fork();
    assert(viewer >= 0);
    if (viewer == 0) {
        close(lifetime[1]);
        char byte;
        _exit(read(lifetime[0], &byte, 1) == 0 ? 0 : 1);
    }
    close(lifetime[0]);
    char pid[32];
    snprintf(pid, sizeof(pid), "%d", viewer);
    assert(monitor_viewer(pid, &uid, &watcher) == 0);
    assert(uid == getuid() && running);
    close(lifetime[1]);
    int status;
    assert(waitpid(viewer, &status, 0) == viewer && status == 0);
    assert(pthread_join(watcher, NULL) == 0);
    assert(!running);
    running = 1;
    puts("Viewer exit and capture shutdown tests passed");
}

int main(void) {
    test_viewer_lifetime();
    capture_context test_context = { .interface_name = "en0", .link_type = DLT_RAW, .process_id = 0, .process_name = "test" };
    assert(supported_link_type(DLT_EN10MB));
    assert(supported_link_type(DLT_RAW));
    assert(supported_link_type(DLT_IPV4));
    assert(supported_link_type(DLT_IPV6));
    assert(!supported_link_type(-1));
    int dns_link_types[] = { DLT_EN10MB, DLT_RAW, DLT_IPV4, DLT_IPV6, DLT_NULL };
    for (size_t index = 0; index < sizeof(dns_link_types) / sizeof(dns_link_types[0]); index++) {
        pcap_t *dead_capture = pcap_open_dead(dns_link_types[index], 65535);
        assert(dead_capture != NULL);
        struct bpf_program dns_filter;
        assert(pcap_compile(dead_capture, &dns_filter, DNS_ANSWER_FILTER, 1, PCAP_NETMASK_UNKNOWN) == 0);
        pcap_freecode(&dns_filter);
        pcap_close(dead_capture);
    }
    log_file = tmpfile();
    assert(log_file != NULL);

    uint8_t dns_response[] = {
        0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
        7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0,
        0, 1, 0, 1,
        0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 203, 0, 113, 9
    };
    assert(parse_dns_response(dns_response, sizeof(dns_response), 7000) == 1);
    char dns_hostname[NI_MAXHOST] = {0};
    assert(cached_dns_hostname("203.0.113.9", 7000, dns_hostname, sizeof(dns_hostname)));
    assert(strcmp(dns_hostname, "example.test") == 0);

    dns_response[sizeof(dns_response) - 1] = 10;
    uint8_t inbound_dns_packet[20 + 8 + sizeof(dns_response)] = {0};
    inbound_dns_packet[0] = 0x45;
    inbound_dns_packet[9] = IPPROTO_UDP;
    inbound_dns_packet[12] = 192;
    inbound_dns_packet[13] = 0;
    inbound_dns_packet[14] = 2;
    inbound_dns_packet[15] = 53;
    inbound_dns_packet[16] = 192;
    inbound_dns_packet[17] = 0;
    inbound_dns_packet[18] = 2;
    inbound_dns_packet[19] = 1;
    inbound_dns_packet[20] = 0;
    inbound_dns_packet[21] = 53;
    inbound_dns_packet[22] = 0xd4;
    inbound_dns_packet[23] = 0x31;
    uint16_t udp_length = (uint16_t)(8 + sizeof(dns_response));
    inbound_dns_packet[24] = (uint8_t)(udp_length >> 8);
    inbound_dns_packet[25] = (uint8_t)udp_length;
    memcpy(inbound_dns_packet + 28, dns_response, sizeof(dns_response));
    capture_context dns_context = { .interface_name = "en0", .link_type = DLT_RAW, .process_id = 0, .process_name = "unknown" };
    struct pcap_pkthdr dns_header = { .ts.tv_sec = 7001, .caplen = sizeof(inbound_dns_packet), .len = sizeof(inbound_dns_packet) };
    dns_packet_callback((unsigned char *)&dns_context, &dns_header, inbound_dns_packet);
    assert(cached_dns_hostname("203.0.113.10", 7001, dns_hostname, sizeof(dns_hostname)));
    assert(strcmp(dns_hostname, "example.test") == 0);
    assert(!cached_dns_hostname("203.0.113.9", 7301, dns_hostname, sizeof(dns_hostname)));
    dns_response[2] = 0x01;
    assert(parse_dns_response(dns_response, sizeof(dns_response), 7000) == 0);

    socket_owners = calloc(2, sizeof(socket_owner));
    assert(socket_owners != NULL);
    socket_owner_count = 1;
    socket_owners[0] = (socket_owner){ .protocol = IPPROTO_TCP, .family = AF_INET, .local_port = 51000, .remote_port = 443, .process_id = 1234 };
    snprintf(socket_owners[0].local_address, sizeof(socket_owners[0].local_address), "192.0.2.10");
    snprintf(socket_owners[0].remote_address, sizeof(socket_owners[0].remote_address), "198.51.100.20");
    snprintf(socket_owners[0].process_name, sizeof(socket_owners[0].process_name), "test-client");
    pid_t resolved_pid = 0;
    char resolved_name[64];
    assert(resolve_socket_owner(IPPROTO_TCP, "192.0.2.10", 51000, "198.51.100.20", 443, &resolved_pid, resolved_name, sizeof(resolved_name)));
    assert(resolved_pid == 1234);
    assert(strcmp(resolved_name, "test-client") == 0);
    assert(!resolve_socket_owner(IPPROTO_TCP, "192.0.2.10", 51000, "198.51.100.21", 443, &resolved_pid, resolved_name, sizeof(resolved_name)));
    socket_owners[1] = socket_owners[0];
    socket_owners[1].process_id = 4321;
    socket_owner_count = 2;
    assert(!resolve_socket_owner(IPPROTO_TCP, "192.0.2.10", 51000, "198.51.100.20", 443, &resolved_pid, resolved_name, sizeof(resolved_name)));
    free(socket_owners);
    socket_owners = NULL;
    socket_owner_count = 0;

    int udp_socket = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    assert(udp_socket >= 0);
    struct sockaddr_in socket_address = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    assert(bind(udp_socket, (struct sockaddr *)&socket_address, sizeof(socket_address)) == 0);
    socklen_t socket_address_length = sizeof(socket_address);
    assert(getsockname(udp_socket, (struct sockaddr *)&socket_address, &socket_address_length) == 0);
    assert(refresh_socket_owners() > 0);
    assert(resolve_socket_owner(IPPROTO_UDP, "127.0.0.1", ntohs(socket_address.sin_port), "127.0.0.1", 53, &resolved_pid, resolved_name, sizeof(resolved_name)));
    assert(resolved_pid == getpid());
    close(udp_socket);
    free(socket_owners);
    socket_owners = NULL;
    socket_owner_count = 0;

    update_flow("en0", "192.0.2.10", 52000, "198.51.100.25", 443, "TCP", 60, 900, 0, 0, "unknown");
    update_flow("en0", "192.0.2.10", 52000, "198.51.100.25", 443, "TCP", 60, 901, 0, 9876, "late-attributed");
    assert(flows != NULL);
    assert(flows->process_id == 9876);
    assert(strcmp(flows->process_name, "late-attributed") == 0);
    flush_idle_flows(931, 0);
    assert(flows == NULL);

    update_flow("en0", "192.0.2.10", 51000, "198.51.100.20", 443, "TCP", 100, 1000, 0, 0, "test");
    update_flow("en0", "192.0.2.10", 51000, "198.51.100.20", 443, "TCP", 200, 1001, 0, 0, "test");
    assert(flows != NULL);
    assert(flows->packet_count == 2);
    assert(flows->captured_bytes == 300);

    update_flow("en0", "192.0.2.10", 51000, "198.51.100.20", 443, "TCP", 54, 1002, 1, 0, "test");
    assert(flows == NULL);
    assert(flow_count == 0);
    long terminal_log_size = ftell(log_file);
    update_flow("en0", "192.0.2.10", 51000, "198.51.100.20", 443, "TCP", 54, 1003, 1, 0, "test");
    assert(flows == NULL);
    assert(flow_count == 0);
    assert(ftell(log_file) == terminal_log_size);
    update_flow("en0", "192.0.2.10", 51000, "198.51.100.20", 443, "TCP", 80, 1004, 0, 0, "test");
    assert(flows == NULL);
    assert(ftell(log_file) == terminal_log_size);
    update_flow("en0", "192.0.2.10", 51000, "198.51.100.20", 443, "TCP", 60, 1005, 2, 0, "test");
    assert(flows != NULL);
    assert(flows->packet_count == 1);
    flush_idle_flows(1035, 0);
    assert(flows == NULL);

    update_flow("en0", "192.0.2.10", 53000, "198.51.100.30", 53, "UDP", 90, 2000, 0, 0, "test");
    flush_idle_flows(2030, 0);
    assert(flows == NULL);
    assert(flow_count == 0);

    uint8_t ipv6_packet[56] = {0};
    uint8_t ipv6_source[16];
    uint8_t ipv6_destination[16];
    assert(inet_pton(AF_INET6, "2001:db8::1", ipv6_source) == 1);
    assert(inet_pton(AF_INET6, "2001:db8::53", ipv6_destination) == 1);
    ipv6_packet[0] = 0x60;
    ipv6_packet[6] = 60;
    memcpy(ipv6_packet + 8, ipv6_source, sizeof(ipv6_source));
    memcpy(ipv6_packet + 24, ipv6_destination, sizeof(ipv6_destination));
    ipv6_packet[40] = 17;
    ipv6_packet[48] = 0x13;
    ipv6_packet[49] = 0x88;
    ipv6_packet[50] = 0;
    ipv6_packet[51] = 53;
    print_transport(ipv6_packet, sizeof(ipv6_packet), sizeof(ipv6_packet), 0, 6, &test_context, 3000);
    assert(flows != NULL);
    assert(strcmp(flows->protocol, "UDP") == 0);
    assert(flows->source_port == 5000);
    assert(flows->destination_port == 53);
    flush_idle_flows(3030, 0);
    assert(flows == NULL);

    uint8_t ipv4_packet[28] = {0};
    ipv4_packet[0] = 0x45;
    ipv4_packet[9] = IPPROTO_ICMP;
    ipv4_packet[12] = 192;
    ipv4_packet[13] = 0;
    ipv4_packet[14] = 2;
    ipv4_packet[15] = 1;
    ipv4_packet[16] = 198;
    ipv4_packet[17] = 51;
    ipv4_packet[18] = 100;
    ipv4_packet[19] = 2;
    print_transport(ipv4_packet, sizeof(ipv4_packet), sizeof(ipv4_packet), 0, 4, &test_context, 4000);
    assert(flows != NULL);
    assert(strcmp(flows->protocol, "ICMP") == 0);
    flush_idle_flows(4030, 0);
    assert(flows == NULL);

    ipv4_packet[9] = 47;
    print_transport(ipv4_packet, sizeof(ipv4_packet), sizeof(ipv4_packet), 0, 4, &test_context, 5000);
    assert(flows != NULL);
    assert(strcmp(flows->protocol, "IP-47") == 0);
    flush_idle_flows(5030, 0);
    assert(flows == NULL);

    ipv4_packet[9] = IPPROTO_UDP;
    ipv4_packet[20] = 0x13;
    ipv4_packet[21] = 0x88;
    ipv4_packet[22] = 0;
    ipv4_packet[23] = 53;
    capture_context pktap_context = { .interface_name = "pktap", .link_type = DLT_PKTAP, .process_id = 0, .process_name = "unknown" };
    uint8_t pktap_v2_packet[92] = {0};
    pktap_v2_packet[0] = 64;
    pktap_v2_packet[3] = 40;
    pktap_v2_packet[4] = 44;
    uint16_t inner_dlt = DLT_IPV4;
    memcpy(pktap_v2_packet + 6, &inner_dlt, sizeof(inner_dlt));
    pid_t process_id_v2 = 6789;
    memcpy(pktap_v2_packet + 28, &process_id_v2, sizeof(process_id_v2));
    uint32_t pktap_v2_flags = 0x00080001;
    memcpy(pktap_v2_packet + 36, &pktap_v2_flags, sizeof(pktap_v2_flags));
    memcpy(pktap_v2_packet + 40, "en0", 4);
    memcpy(pktap_v2_packet + 44, "test-v2", 8);
    memcpy(pktap_v2_packet + 64, ipv4_packet, sizeof(ipv4_packet));
    struct pcap_pkthdr pktap_v2_header = { .ts.tv_sec = 6000, .caplen = sizeof(pktap_v2_packet), .len = sizeof(pktap_v2_packet) };
    packet_callback((unsigned char *)&pktap_context, &pktap_v2_header, pktap_v2_packet);
    assert(flows != NULL);
    assert(flows->process_id == process_id_v2);
    assert(strcmp(flows->process_name, "test-v2") == 0);
    assert(strcmp(flows->interface_name, "en0") == 0);
    pktap_v2_flags = 0x00080002;
    memcpy(pktap_v2_packet + 36, &pktap_v2_flags, sizeof(pktap_v2_flags));
    packet_callback((unsigned char *)&pktap_context, &pktap_v2_header, pktap_v2_packet);
    assert(flows->packet_count == 1);
    flush_idle_flows(6030, 0);
    assert(flows == NULL);

    uint8_t pktap_v1_packet[184] = {0};
    uint32_t pktap_v1_length = 156;
    uint32_t pktap_v1_type = 1;
    uint32_t pktap_v1_dlt = DLT_IPV4;
    pid_t process_id_v1 = 4321;
    memcpy(pktap_v1_packet, &pktap_v1_length, sizeof(pktap_v1_length));
    memcpy(pktap_v1_packet + 4, &pktap_v1_type, sizeof(pktap_v1_type));
    memcpy(pktap_v1_packet + 8, &pktap_v1_dlt, sizeof(pktap_v1_dlt));
    memcpy(pktap_v1_packet + 12, "en0", 4);
    uint32_t pktap_v1_flags = 1;
    memcpy(pktap_v1_packet + 36, &pktap_v1_flags, sizeof(pktap_v1_flags));
    memcpy(pktap_v1_packet + 52, &process_id_v1, sizeof(process_id_v1));
    memcpy(pktap_v1_packet + 56, "test-v1", 8);
    memcpy(pktap_v1_packet + 156, ipv4_packet, sizeof(ipv4_packet));
    struct pcap_pkthdr pktap_v1_header = { .ts.tv_sec = 7000, .caplen = sizeof(pktap_v1_packet), .len = sizeof(pktap_v1_packet) };
    packet_callback((unsigned char *)&pktap_context, &pktap_v1_header, pktap_v1_packet);
    assert(flows != NULL);
    assert(flows->process_id == process_id_v1);
    assert(strcmp(flows->process_name, "test-v1") == 0);
    flush_idle_flows(7030, 0);
    assert(flows == NULL);

    update_flow("en0", "192.0.2.22", 54000, "198.51.100.40", 443, "TCP", 60, 8000, 0, 123, "test-live");
    assert(flows != NULL);
    uint64_t live_flow_id = flows->flow_id;
    long live_log_start = ftell(log_file);
    flush_live_flows(8000);
    update_flow("en0", "192.0.2.22", 54000, "198.51.100.40", 443, "TCP", 100, 8001, 0, 123, "test-live");
    assert(flows->flow_id == live_flow_id);
    flush_live_flows(8001);
    flush_live_flows(8002);
    long live_log_end = ftell(log_file);
    char live_flow_log[1024] = {0};
    assert(live_log_end > live_log_start);
    assert(fseek(log_file, live_log_start, SEEK_SET) == 0);
    assert(fread(live_flow_log, 1, (size_t)(live_log_end - live_log_start), log_file) > 0);
    assert(strstr(live_flow_log, "[LIVE]") != NULL);
    assert(strstr(live_flow_log, "flow_id=") != NULL);
    assert(strstr(live_flow_log, "packets=2 captured_bytes=160") != NULL);
    assert(fseek(log_file, 0, SEEK_END) == 0);
    flush_idle_flows(8032, 0);

    FILE *burst = tmpfile();
    assert(burst != NULL);
    pcap_t *raw = pcap_open_dead(DLT_RAW, 65535);
    assert(raw != NULL);
    pcap_dumper_t *writer = pcap_dump_fopen(raw, fdopen(dup(fileno(burst)), "wb"));
    assert(writer != NULL);
    struct pcap_pkthdr burst_header = { .ts.tv_sec = 9000, .caplen = sizeof(ipv4_packet), .len = sizeof(ipv4_packet) };
    for (int i = 0; i < 1024; i++) pcap_dump((unsigned char *)writer, &burst_header, ipv4_packet);
    pcap_dump_close(writer);
    pcap_close(raw);
    rewind(burst);
    char error_buffer[PCAP_ERRBUF_SIZE] = {0};
    pcap_t *replay = pcap_fopen_offline(burst, error_buffer);
    assert(replay != NULL);
    int dispatched = dispatch_outgoing(replay, &test_context);
    assert(dispatched >= 0);
    assert(flow_count == 1 && flows->packet_count == 1024);
    pcap_close(replay);
    flush_live_flows(9001);
    assert(flow_count == 1 && flows->last_live_packet_count == 1024 && flows->last_seen == 9000);
    flush_idle_flows(9030, 0);

    reverse_dns_thread_count = 1;
    long short_start = ftell(log_file);
    update_flow("en0", "192.0.2.22", 55000, "198.51.100.41", 443, "TCP", 60, 9100, 1, 123, "short");
    assert(pending_flow_log_count == 1);
    assert(ftell(log_file) > short_start);
    assert(fseek(log_file, short_start, SEEK_SET) == 0);
    char short_log[512];
    assert(fgets(short_log, sizeof(short_log), log_file) != NULL);
    assert(strstr(short_log, "[LIVE]") && strstr(short_log, "process=\"short\""));
    assert(fseek(log_file, 0, SEEK_END) == 0);
    reverse_dns_thread_count = 0;
    pending_flow_log_count = 0;
    pending_flow_log_tail = 0;
    puts("Live burst replay and short connection before DNS tests passed");

    flow_entry named_flow = { .interface_name = "en0", .source = "192.0.2.1", .destination = "198.51.100.2", .source_port = 50000, .destination_port = 443, .protocol = "TCP", .process_name = "test", .flow_id = 42, .packet_count = 1, .captured_bytes = 60, .first_seen = 8000, .last_seen = 8000 };
    app_name_from_path("/usr/bin/curl", named_flow.app_name, sizeof(named_flow.app_name));
    assert(named_flow.app_name[0] == '\0');
    app_name_from_path("/Applications/Example Browser.app/Contents/Frameworks/Helper.app/Contents/MacOS/Helper", named_flow.app_name, sizeof(named_flow.app_name));
    assert(strcmp(named_flow.app_name, "Example Browser") == 0);
    long named_flow_log_start = ftell(log_file);
    write_flow_log(&named_flow, "FLOW", "idle", "source.example", "destination.example");
    long named_flow_log_end = ftell(log_file);
    char named_flow_log[512] = {0};
    assert(named_flow_log_end > named_flow_log_start);
    assert(fseek(log_file, named_flow_log_start, SEEK_SET) == 0);
    assert(fread(named_flow_log, 1, (size_t)(named_flow_log_end - named_flow_log_start), log_file) > 0);
    assert(strstr(named_flow_log, "source_host=\"source.example\"") != NULL);
    assert(strstr(named_flow_log, "destination_host=\"destination.example\"") != NULL);
    assert(strstr(named_flow_log, "flow_id=42") != NULL);
    assert(strstr(named_flow_log, "app=\"Example Browser\"") != NULL);
    assert(fseek(log_file, 0, SEEK_END) == 0);

    fclose(log_file);
    log_file = NULL;

    log_owner_uid = getuid();
    log_owner_gid = getgid();
    char temporary_path[] = "/tmp/netcop-rotation-XXXXXX";
    int temporary_descriptor = mkstemp(temporary_path);
    assert(temporary_descriptor >= 0);
    close(temporary_descriptor);
    unlink(temporary_path);
    snprintf(log_path, sizeof(log_path), "%s", temporary_path);
    log_file = fopen(log_path, "w");
    assert(log_file != NULL);
    assert(ftruncate(fileno(log_file), max_log_size) == 0);
    log_message("TEST", "rotation boundary crossed");
    char backup_path[PATH_MAX];
    snprintf(backup_path, sizeof(backup_path), "%s.1", log_path);
    struct stat backup_status;
    struct stat active_status;
    assert(stat(backup_path, &backup_status) == 0);
    assert(backup_status.st_size == max_log_size);
    assert(stat(log_path, &active_status) == 0);
    assert(active_status.st_size > 0);
    fclose(log_file);
    log_file = NULL;
    unlink(log_path);
    unlink(backup_path);
    return 0;
}
