#ifndef WTF_ICE_INTERNAL_H
#define WTF_ICE_INTERNAL_H

#include "types.h"
#include "wtf_ice.h"

typedef struct wtf_ice_binding wtf_ice_binding;

typedef enum {
    WTF_ICE_CONNECTION_DISPOSED,
    WTF_ICE_CONNECTION_SHUTDOWN_COMPLETE
} wtf_ice_connection_end;

void wtf_ice_runtime_destroy(wtf_context* context);
void wtf_ice_server_stop(wtf_server* server);
QUIC_STATUS wtf_ice_listener_start(wtf_server* server, wtf_ice_binding* binding,
                                   QUIC_WTF_ICE_BINDING socket, const QUIC_ADDR* local,
                                   HQUIC* listener);
wtf_server* wtf_ice_binding_server(wtf_ice_binding* binding);
QUIC_STATUS wtf_ice_admit(wtf_ice_binding* binding, wtf_connection* conn, const QUIC_ADDR* local,
                          const QUIC_ADDR* remote);
QUIC_STATUS wtf_ice_client_path(wtf_client* client, wtf_connection* conn, uint16_t* port);
void wtf_ice_conn_closed(wtf_connection* conn, wtf_ice_connection_end end);
void wtf_ice_migration_completed(wtf_connection* conn, QUIC_STATUS status);
void wtf_ice_peer_address_changed(wtf_connection* conn, const QUIC_ADDR* remote);
void wtf_ice_classify_interface(const QUIC_ADDR* local, wtf_interface_info_t* info);
typedef void (*wtf_ice_local_address_cb)(const struct sockaddr* address,
                                         const wtf_interface_info_t* info, void* context);
void wtf_ice_enumerate_local_addresses(bool classify, wtf_ice_local_address_cb callback,
                                       void* context);
bool wtf_ice_is_usable_local_address(const QUIC_ADDR* address);

#endif
