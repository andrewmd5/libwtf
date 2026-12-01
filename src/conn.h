#ifndef WTF_CONN_H
#define WTF_CONN_H
#include "types.h"
#ifdef __cplusplus
extern "C" {
#endif

QUIC_CONNECTION_CALLBACK wtf_connection_callback;

wtf_connection* wtf_connection_create(wtf_server* server, HQUIC quic_connection);
wtf_connection* wtf_connection_create_client(wtf_client* client, HQUIC quic_connection);
void wtf_connection_destroy(wtf_connection* conn);
void wtf_connection_add_ref(wtf_connection* conn);
void wtf_connection_release(wtf_connection* conn);
void wtf_connection_close_transport(wtf_connection* conn, bool shutdown);
bool wtf_connection_pin_transport(wtf_connection* conn, HQUIC* handle, const QUIC_API_TABLE** api,
                                  bool* pinned);
void wtf_connection_unpin_transport(wtf_connection* conn, QUIC_CONNECTION_CLOSE_FN close_fn,
                                    bool pinned);
typedef enum {
    WTF_TRANSPORT_GET_PARAM,
    WTF_TRANSPORT_SET_PARAM,
    WTF_TRANSPORT_SHUTDOWN
} wtf_transport_operation;

QUIC_STATUS wtf_connection_transport(wtf_connection* conn, wtf_transport_operation operation,
    uint32_t param, uint32_t* size, void* buffer);
wtf_result_t wtf_connection_get_statistics(wtf_connection* conn, QUIC_STATISTICS_V2* stats,
                                            uint32_t* size);
wtf_session* wtf_connection_find_session(wtf_connection* conn, uint64_t session_id);
bool wtf_connection_uses_webtransport_flow_control(const wtf_connection* conn);
bool wtf_connection_uses_original_draft02(const wtf_connection* conn);

bool wtf_connection_associate_stream_with_session(wtf_connection* conn, wtf_http3_stream* h3_stream,
                                                  wtf_session* session);

#ifdef __cplusplus
}
#endif
#endif  // WTF_CONN_H
