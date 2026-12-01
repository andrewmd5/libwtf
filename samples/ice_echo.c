#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <netdb.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "wtf_ice.h"

static const char echo_path[] = "/echo";
static const char greeting[] = "hello over ICE";

enum stage {
    GATHERING,
    NOMINATED,
    SESSION_OPEN,
    ECHO_COMPLETE,
    FAILED
};

struct peer {
    const char* name;
    FILE* signaling;
    int signaling_fd;
    wtf_ice_t* ice;
    pthread_mutex_t mutex;
    pthread_cond_t changed;
    enum stage stage;
    wtf_result_t result;
};

static void log_message(wtf_log_level_t level, const char* component, const char* file, int line,
                        const char* message, void* context)
{
    (void)level;
    (void)file;
    (void)line;
    const struct peer* peer = context;
    fprintf(stderr, "[%s] %s: %s\n", peer->name, component, message);
}

// Callbacks and the signaling reader publish progress. The main thread waits for it.
static void publish(struct peer* peer, enum stage stage, wtf_result_t result)
{
    pthread_mutex_lock(&peer->mutex);
    if (peer->stage < stage && peer->stage != ECHO_COMPLETE) {
        peer->stage = stage;
        peer->result = result;
        pthread_cond_signal(&peer->changed);
    }
    pthread_mutex_unlock(&peer->mutex);
}

static wtf_result_t wait_for(struct peer* peer, enum stage stage, int seconds)
{
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += seconds;

    pthread_mutex_lock(&peer->mutex);
    int error = 0;
    while (peer->stage < stage && error == 0) {
        error = pthread_cond_timedwait(&peer->changed, &peer->mutex, &deadline);
    }
    wtf_result_t result = peer->result;
    if (peer->stage < stage) {
        result = WTF_ERROR_INTERNAL;
        if (error == ETIMEDOUT) {
            result = WTF_ERROR_TIMEOUT;
        }
    }
    pthread_mutex_unlock(&peer->mutex);
    return result;
}

// Trickle ICE messages travel as tab-separated lines over the broker's TCP connection.
// Libwtf calls this on its ICE worker. dprintf consumes the borrowed strings immediately.
static void send_signal(wtf_ice_t* ice, const wtf_ice_signal_t* signal, void* context)
{
    (void)ice;
    struct peer* peer = context;
    // The main thread may be blocked in fgets() holding the input stream's lock.
    const int fd = peer->signaling_fd;
    int written;
    switch (signal->type) {
        case WTF_ICE_DESCRIPTION:
            printf("[%s] ICE description\n", peer->name);
            written = dprintf(fd, "D\t%s\t%s\n", signal->ufrag, signal->password);
            break;
        case WTF_ICE_CANDIDATE:
            printf("[%s] %s\n", peer->name, signal->candidate);
            written = dprintf(fd, "C\t%s\t%s\n", signal->ufrag, signal->candidate);
            break;
        case WTF_ICE_END_OF_CANDIDATES:
            printf("[%s] ICE end-of-candidates\n", peer->name);
            written = dprintf(fd, "E\t%s\n", signal->ufrag);
            break;
        default:
            return;
    }
    if (written < 0) {
        perror("send ICE signal");
        publish(peer, FAILED, WTF_ERROR_CONNECTION_ABORTED);
        shutdown(fd, SHUT_RDWR);
    }
}

static wtf_result_t receive_signals(struct peer* peer)
{
    char line[1024];
    while (fgets(line, sizeof(line), peer->signaling)) {
        char* end = strchr(line, '\n');
        if (!end || line[1] != '\t') {
            return WTF_ERROR_PROTOCOL_VIOLATION;
        }
        *end = '\0';
        char* ufrag = line + 2;
        char* payload = strchr(ufrag, '\t');
        if (payload) {
            *payload++ = '\0';
        }

        wtf_ice_signal_t signal = {.ufrag = ufrag};
        if (line[0] == 'D' && payload) {
            signal.type = WTF_ICE_DESCRIPTION;
            signal.password = payload;
        } else if (line[0] == 'C' && payload) {
            signal.type = WTF_ICE_CANDIDATE;
            signal.candidate = payload;
        } else if (line[0] == 'E' && !payload) {
            signal.type = WTF_ICE_END_OF_CANDIDATES;
        } else {
            return WTF_ERROR_PROTOCOL_VIOLATION;
        }

        wtf_result_t result = wtf_ice_apply_remote_signal(peer->ice, &signal);
        if (result != WTF_SUCCESS) {
            return result;
        }
    }
    if (ferror(peer->signaling)) {
        return WTF_ERROR_CONNECTION_ABORTED;
    }
    return WTF_SUCCESS;
}

static void* receive_client_signals(void* context)
{
    struct peer* peer = context;
    wtf_result_t result = receive_signals(peer);
    if (result == WTF_SUCCESS) {
        result = WTF_ERROR_CONNECTION_ABORTED;
    }
    // The peer must keep signaling open until the exchange finishes.
    publish(peer, FAILED, result);
    return NULL;
}

static void ice_state_changed(wtf_ice_t* ice, wtf_ice_state_t state, wtf_result_t result,
                              void* context)
{
    struct peer* peer = context;
    if (state == WTF_ICE_COMPLETED) {
        wtf_ice_pair_info_t pair;
        if (wtf_ice_get_nominated_pair(ice, &pair) == WTF_SUCCESS) {
            printf("[%s] ICE pair nominated (local priority %" PRIu32 ", remote priority %" PRIu32
                   ", pair priority %" PRIu64 ")\n",
                   peer->name, pair.local_candidate.priority, pair.remote_candidate.priority,
                   pair.priority);
        }
        publish(peer, NOMINATED, WTF_SUCCESS);
    } else if (state == WTF_ICE_FAILED) {
        fprintf(stderr, "[%s] ICE failed: %s\n", peer->name, wtf_result_to_string(result));
        publish(peer, FAILED, result);
        shutdown(peer->signaling_fd, SHUT_RDWR);
    }
}

static void print_peer_address(struct peer* peer, wtf_session_t* session)
{
    struct sockaddr_storage address;
    size_t size = sizeof(address);
    char host[NI_MAXHOST], port[NI_MAXSERV];
    if (wtf_session_get_peer_address(session, &address, &size) == WTF_SUCCESS) {
        if (address.ss_family == AF_INET) {
            size = sizeof(struct sockaddr_in);
        }
        if (getnameinfo((struct sockaddr*)&address, (socklen_t)size, host, sizeof(host), port,
                        sizeof(port), NI_NUMERICHOST | NI_NUMERICSERV)
            == 0) {
            printf("[%s] WebTransport connected to [%s]:%s\n", peer->name, host, port);
            return;
        }
    }
    printf("[%s] WebTransport connected\n", peer->name);
}

static void server_session(const wtf_session_event_t* event)
{
    struct peer* peer = event->user_context;
    if (event->type == WTF_SESSION_EVENT_CONNECTED) {
        print_peer_address(peer, event->session);
    } else if (event->type == WTF_SESSION_EVENT_DATAGRAM_RECEIVED) {
        wtf_result_t result = wtf_session_send_datagram_copy(
            event->session, event->datagram_received.data, event->datagram_received.length);
        if (result == WTF_SUCCESS) {
            printf("[server] echoed the datagram\n");
            publish(peer, ECHO_COMPLETE, WTF_SUCCESS);
        } else {
            publish(peer, FAILED, result);
        }
    } else if (event->type == WTF_SESSION_EVENT_DISCONNECTED) {
        publish(peer, FAILED, WTF_ERROR_CONNECTION_ABORTED);
    }
}

static void client_session(const wtf_session_event_t* event)
{
    struct peer* peer = event->user_context;
    if (event->type == WTF_SESSION_EVENT_CONNECTED) {
        print_peer_address(peer, event->session);
        publish(peer, SESSION_OPEN, WTF_SUCCESS);
    } else if (event->type == WTF_SESSION_EVENT_DATAGRAM_RECEIVED) {
        if (event->datagram_received.length != sizeof(greeting) - 1
            || memcmp(event->datagram_received.data, greeting, sizeof(greeting) - 1) != 0) {
            publish(peer, FAILED, WTF_ERROR_PROTOCOL_VIOLATION);
            return;
        }
        printf("[client] received echo \"%s\"\n", greeting);
        publish(peer, ECHO_COMPLETE, WTF_SUCCESS);
    } else if (event->type == WTF_SESSION_EVENT_DISCONNECTED) {
        publish(peer, FAILED, WTF_ERROR_CONNECTION_ABORTED);
    }
}

static wtf_connection_decision_t accept_ice(const wtf_connection_request_t* request,
                                            wtf_connection_response_t* response, void* context)
{
    (void)response;
    struct peer* peer = context;
    if (!request->path || strcmp(request->path, echo_path) != 0) {
        return WTF_CONNECTION_REJECT;
    }
    wtf_ice_t* nominated = NULL;
    if (wtf_connection_request_get_ice(request, &nominated) != WTF_SUCCESS) {
        return WTF_CONNECTION_REJECT;
    }
    wtf_connection_decision_t decision = WTF_CONNECTION_REJECT;
    if (nominated == peer->ice) {
        decision = WTF_CONNECTION_ACCEPT;
    }
    wtf_ice_unref(nominated);
    return decision;
}

static wtf_result_t attach_server(wtf_context_t* context, struct peer* peer, const char* cert,
                                  const char* key)
{
    wtf_certificate_config_t certificate = {
        .cert_type = WTF_CERT_TYPE_FILE,
        .cert_data.file = {.cert_path = cert, .key_path = key},
    };
    wtf_server_config_t config = {
        .host = "127.0.0.1",
        .cert_config = &certificate,
        .draft = WTF_WEBTRANSPORT_DRAFT_07,
        .connection_validator = accept_ice,
        .session_callback = server_session,
        .user_context = peer,
    };
    wtf_server_t* server;
    wtf_result_t result = wtf_server_create(context, &config, &server);
    if (result != WTF_SUCCESS) {
        return result;
    }
    result = wtf_server_start(server);
    if (result != WTF_SUCCESS) {
        return result;
    }
    return wtf_server_attach_ice(server, peer->ice);
}

static wtf_result_t dial_and_echo(wtf_context_t* context, struct peer* peer, const char* cert)
{
    // The URL provides the HTTPS authority. The nominated pair provides the UDP endpoint.
    wtf_client_config_t config = {
        .url = "https://localhost:1/echo",
        .draft = WTF_WEBTRANSPORT_DRAFT_07,
        .pinned_server_certificate_file = cert,
        .handshake_timeout_ms = 10000,
        .session_callback = client_session,
        .user_context = peer,
    };
    wtf_client_t* client;
    wtf_result_t result = wtf_client_create_ice(context, &config, peer->ice, &client);
    if (result != WTF_SUCCESS) {
        return result;
    }
    wtf_session_t* session;
    result = wtf_client_open(client, &session);
    if (result != WTF_SUCCESS) {
        return result;
    }

    result = wait_for(peer, SESSION_OPEN, 15);
    if (result != WTF_SUCCESS) {
        goto release_session;
    }
    result = wtf_session_send_datagram_copy(session, greeting, sizeof(greeting) - 1);
    if (result != WTF_SUCCESS) {
        goto release_session;
    }
    result = wait_for(peer, ECHO_COMPLETE, 15);
    if (result == WTF_SUCCESS) {
        result = wtf_session_close(session, 0, NULL);
    }

release_session:
    wtf_session_unref(session);
    return result;
}

int main(int argc, char** argv)
{
    if (argc != 7 || (strcmp(argv[1], "server") != 0 && strcmp(argv[1], "client") != 0)) {
        fprintf(stderr, "Run this sample with python3 samples/run_ice_echo.py\n");
        return EXIT_FAILURE;
    }
    char* end;
    long fd = strtol(argv[2], &end, 10);
    if (end == argv[2] || *end || fd < 0 || fd > INT_MAX) {
        fprintf(stderr, "Invalid signaling file descriptor\n");
        return EXIT_FAILURE;
    }
    FILE* signaling = fdopen((int)fd, "r");
    if (!signaling) {
        perror("open signaling socket");
        return EXIT_FAILURE;
    }
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IOLBF, 0);

    struct peer peer = {
        .name = argv[1],
        .signaling = signaling,
        .signaling_fd = (int)fd,
        .mutex = PTHREAD_MUTEX_INITIALIZER,
        .changed = PTHREAD_COND_INITIALIZER,
    };
    wtf_ice_config_t ice = {
        .role = WTF_ICE_CONTROLLING,
        .on_signal = send_signal,
        .on_state = ice_state_changed,
        .user_context = &peer,
    };
    if (strcmp(peer.name, "server") == 0) {
        ice.role = WTF_ICE_CONTROLLED;
    }
    if (*argv[3]) {
        ice.stun_host = argv[3];
        ice.stun_port = 3478;
    }
    if (*argv[4]) {
        ice.bind_address = argv[4];
    }

    wtf_context_t* context = NULL;
    wtf_context_config_t config = {
        .log_level = WTF_LOG_LEVEL_WARN, .log_callback = log_message, .log_user_context = &peer};
    wtf_result_t result = wtf_context_create(&config, &context);
    if (result != WTF_SUCCESS) {
        goto cleanup;
    }
    result = wtf_ice_create(context, &ice, &peer.ice);
    if (result != WTF_SUCCESS) {
        goto cleanup;
    }
    if (ice.role == WTF_ICE_CONTROLLED) {
        result = attach_server(context, &peer, argv[5], argv[6]);
        if (result != WTF_SUCCESS) {
            goto cleanup;
        }
    }

    result = wtf_ice_start(peer.ice);
    if (result != WTF_SUCCESS) {
        goto cleanup;
    }
    if (ice.role == WTF_ICE_CONTROLLED) {
        // Session callbacks can echo while the server continues reading signaling until EOF.
        result = receive_signals(&peer);
        if (result == WTF_SUCCESS) {
            result = wait_for(&peer, ECHO_COMPLETE, 15);
        }
    } else {
        // The nominated path is ready even if STUN gathering is still running.
        pthread_t receiver;
        int error = pthread_create(&receiver, NULL, receive_client_signals, &peer);
        if (error != 0) {
            fprintf(stderr, "[client] start signaling reader: %s\n", strerror(error));
            result = WTF_ERROR_INTERNAL;
            goto cleanup;
        }
        result = wait_for(&peer, NOMINATED, 42);
        if (result == WTF_SUCCESS) {
            result = dial_and_echo(context, &peer, argv[5]);
        }
        shutdown(peer.signaling_fd, SHUT_RD);
        pthread_join(receiver, NULL);
    }

cleanup:
    wtf_ice_close(peer.ice);
    wtf_context_destroy(context);
    wtf_ice_unref(peer.ice);
    shutdown(peer.signaling_fd, SHUT_WR);
    fclose(signaling);
    pthread_cond_destroy(&peer.changed);
    pthread_mutex_destroy(&peer.mutex);

    if (result != WTF_SUCCESS) {
        fprintf(stderr, "[%s] %s\n", peer.name, wtf_result_to_string(result));
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
