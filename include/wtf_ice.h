//! @file wtf_ice.h
//! @brief Experimental ICE signaling, path selection, and QUIC migration.
//!
//! Enable `WTF_EXPERIMENTAL_ICE` with the bundled MsQuic backend. The application
//! delivers signaling between peers. Use an authenticated signaling channel and
//! keep ICE passwords out of logs.

#ifndef WTF_ICE_H
#define WTF_ICE_H

#include "wtf.h"

#ifdef __cplusplus
extern "C" {
#endif

//! @brief The local endpoint's role in candidate nomination.
typedef enum {
    WTF_ICE_CONTROLLING,  //!< Client role. Nominates the candidate pair.
    WTF_ICE_CONTROLLED    //!< Server role. Accepts nomination from the controlling peer.
} wtf_ice_role_t;

//! @brief How an ICE generation obtains a UDP binding.
typedef enum {
    WTF_ICE_PER_PEER_SOCKET,  //!< Allocate a dedicated binding for the peer.
    WTF_ICE_SHARED_SOCKET     //!< Reuse a matching server binding on a fixed port.
} wtf_ice_socket_mode_t;

//! @brief Connectivity state of one ICE generation.
typedef enum {
    WTF_ICE_NEW,        //!< The generation has been created and gathering has yet to start.
    WTF_ICE_CHECKING,   //!< The generation is gathering candidates and checking pairs.
    WTF_ICE_CONNECTED,  //!< At least one candidate pair passed a connectivity check.
    WTF_ICE_COMPLETED,  //!< A nominated pair is ready to carry QUIC.
    WTF_ICE_FAILED,     //!< The generation failed. The state callback supplies the error.
    WTF_ICE_CLOSED      //!< The generation was closed or retired.
} wtf_ice_state_t;

//! @brief Best-effort classification of a local network interface.
typedef enum {
    WTF_INTERFACE_UNKNOWN,   //!< The platform could not classify the interface.
    WTF_INTERFACE_ETHERNET,  //!< Wired Ethernet interface.
    WTF_INTERFACE_WIFI,      //!< Wi-Fi interface.
    WTF_INTERFACE_CELLULAR,  //!< Cellular interface.
    WTF_INTERFACE_TUNNEL,    //!< Tunnel or point-to-point interface.
    WTF_INTERFACE_LOOPBACK   //!< Loopback interface.
} wtf_interface_type_t;

//! @brief Local interface information for a candidate pair or an active QUIC path.
typedef struct {
    uint32_t index;             //!< OS interface index, or zero if unavailable.
    wtf_interface_type_t type;  //!< Interface classification, which may be `WTF_INTERFACE_UNKNOWN`.
} wtf_interface_info_t;

//! @brief Address family used by portable ICE endpoints.
typedef enum {
    WTF_ICE_ADDRESS_NONE,  //!< No address is available.
    WTF_ICE_ADDRESS_IPV4,  //!< First four bytes contain the IPv4 address.
    WTF_ICE_ADDRESS_IPV6   //!< All sixteen bytes contain the IPv6 address.
} wtf_ice_address_family_t;

//! @brief Numeric UDP endpoint. Address bytes use network byte order.
typedef struct {
    wtf_ice_address_family_t family;
    uint8_t address[16];
    uint16_t port;      //!< UDP port in host byte order.
    uint32_t scope_id;  //!< IPv6 scope ID. Zero for unscoped IPv6 and for IPv4.
} wtf_ice_endpoint_t;

//! @brief ICE candidate type. Libwtf's direct UDP profile gathers host and reflexive candidates.
typedef enum {
    WTF_ICE_CANDIDATE_UNKNOWN,
    WTF_ICE_CANDIDATE_HOST,
    WTF_ICE_CANDIDATE_SERVER_REFLEXIVE,
    WTF_ICE_CANDIDATE_PEER_REFLEXIVE
} wtf_ice_candidate_type_t;

//! @brief Typed metadata for a UDP candidate of component 1.
typedef struct {
    wtf_ice_candidate_type_t type;
    uint32_t priority;            //!< ICE priority from the candidate attribute.
    char foundation[33];          //!< NUL-terminated ICE foundation.
    wtf_ice_endpoint_t endpoint;  //!< Advertised or discovered transport address.
    wtf_ice_endpoint_t related;   //!< Base address if known. Otherwise its family is NONE.
} wtf_ice_candidate_t;

//! @brief Snapshot of one nominated pair and the UDP endpoints used by QUIC.
typedef struct {
    uint32_t generation;  //!< Generation number, local to this context.
    wtf_ice_role_t role;  //!< Effective ICE role when the pair was nominated.
    uint64_t priority;    //!< ICE candidate-pair priority.
    wtf_ice_candidate_t local_candidate;
    wtf_ice_candidate_t remote_candidate;
    wtf_ice_endpoint_t local_endpoint;  //!< The actual local UDP source, including behind NAT.
    wtf_ice_endpoint_t remote_endpoint;
    wtf_interface_info_t local_interface;
} wtf_ice_pair_info_t;

//! @brief Local candidate gathering state, independent of connectivity checks.
typedef enum {
    WTF_ICE_GATHERING_NEW,      //!< Local discovery has not yet started.
    WTF_ICE_GATHERING_ACTIVE,   //!< Host or STUN discovery is still in progress.
    WTF_ICE_GATHERING_COMPLETE  //!< Local discovery finished or was stopped.
} wtf_ice_gathering_state_t;

//! @brief Reason a generation reached WTF_ICE_FAILED.
typedef enum {
    WTF_ICE_FAILURE_NONE,
    WTF_ICE_FAILURE_BINDING,
    WTF_ICE_FAILURE_NO_LOCAL_CANDIDATES,
    WTF_ICE_FAILURE_CHECKLIST_EXHAUSTED,
    WTF_ICE_FAILURE_CONSENT_EXPIRED,
    WTF_ICE_FAILURE_ROUTE_CONFLICT,
    WTF_ICE_FAILURE_INTERNAL
} wtf_ice_failure_t;

//! @brief Current state of one generation.
typedef struct {
    uint32_t generation;
    wtf_ice_role_t role;  //!< Effective role, including any ICE role switch.
    wtf_ice_state_t state;
    wtf_ice_gathering_state_t gathering;
    wtf_ice_failure_t failure;  //!< NONE until the generation fails.
    wtf_result_t result;        //!< Failure result, or WTF_SUCCESS.
} wtf_ice_status_t;

//! @brief Local gathering problem. Connectivity can continue on other candidates.
typedef enum {
    WTF_ICE_GATHERING_STUN_RESOLUTION_FAILED,
    WTF_ICE_GATHERING_STUN_NO_BASE,
    WTF_ICE_GATHERING_STUN_SEND_FAILED,
    WTF_ICE_GATHERING_STUN_TIMEOUT,
    WTF_ICE_GATHERING_STUN_REJECTED,
    WTF_ICE_GATHERING_CANDIDATE_LIMIT
} wtf_ice_gathering_issue_t;

//! @brief Details of a local gathering problem. The callback owns the lifetime.
typedef struct {
    wtf_ice_gathering_issue_t issue;
    wtf_result_t result;
    const char* stun_host;      //!< Configured hostname, if the issue involves a STUN server.
    uint16_t stun_port;         //!< Configured port, with the default already resolved.
    uint16_t stun_error_code;   //!< STUN error response code, or zero when unavailable.
    wtf_ice_endpoint_t local;   //!< Local endpoint used for the request, if available.
    wtf_ice_endpoint_t server;  //!< STUN endpoint used for the request, if available.
} wtf_ice_gathering_error_t;

//! @brief Sentinel for an ICE statistic that has no sample.
#define WTF_ICE_STAT_UNAVAILABLE UINT64_MAX

//! @brief STUN connectivity and consent statistics for one ICE generation.
typedef struct {
    uint64_t checks_sent;                 //!< Connectivity requests sent, including retransmits.
    uint64_t check_responses_received;    //!< Valid success responses to connectivity checks.
    uint64_t consent_requests_sent;       //!< Requests sent to refresh consent after nomination.
    uint64_t consent_responses_received;  //!< Valid success responses to consent requests.
    uint64_t last_rtt_us;     //!< Last valid STUN peer RTT, or WTF_ICE_STAT_UNAVAILABLE.
    uint64_t consent_age_us;  //!< Age of the most recent valid response for the
                              //!< nominated pair, or WTF_ICE_STAT_UNAVAILABLE.
} wtf_ice_stats_t;

//! @brief Local preference applied to addresses of a given interface type.
typedef enum {
    WTF_ICE_INTERFACE_DEFAULT,  //!< Use the default ranking.
    WTF_ICE_INTERFACE_PREFER,   //!< Rank ahead of default interfaces for the same candidate type.
    WTF_ICE_INTERFACE_AVOID,    //!< Rank below default interfaces. Remains available as a fallback.
    WTF_ICE_INTERFACE_EXCLUDE   //!< Do not gather or check from these interfaces.
} wtf_ice_interface_preference_t;

//! @brief One rule for the generation's local interface policy.
typedef struct {
    wtf_interface_type_t type;
    wtf_ice_interface_preference_t preference;
} wtf_ice_interface_rule_t;

//! @brief The message types exchanged by the application's Trickle ICE signaling.
typedef enum {
    WTF_ICE_DESCRIPTION,       //!< Initial username fragment and password.
    WTF_ICE_CANDIDATE,         //!< A candidate for the generation named by the username fragment.
    WTF_ICE_END_OF_CANDIDATES  //!< Gathering is complete for this generation.
} wtf_ice_signal_type_t;

//! @brief A signaling message for one ICE generation.
//!
//! Deliver each message once and in order. Send the description first, followed by
//! candidates and the end-of-candidates marker. The marker uses only `type` and `ufrag`.
typedef struct {
    wtf_ice_signal_type_t type;  //!< Selects the active payload member.
    const char* ufrag;  //!< NUL-terminated username fragment identifying the sender's generation.

    union {
        const char* password;  //!< NUL-terminated ICE password for `WTF_ICE_DESCRIPTION`.
        //! NUL-terminated RFC 8839 candidate attribute for `WTF_ICE_CANDIDATE`, beginning with
        //! `candidate:`.
        const char* candidate;
    };

    //! Borrowed typed metadata on an outgoing candidate. Ignored on input.
    const wtf_ice_candidate_t* candidate_info;
} wtf_ice_signal_t;

//! @brief Settings and callbacks for one ICE generation.
//!
//! Creation copies the structure and its strings. Callback arguments are borrowed for
//! the duration of the call. Copy a signal and its strings to use them asynchronously.
//! Call wtf_ice_ref() to keep a generation beyond the callback. Callbacks run serially
//! on the context's ICE worker. Keep `user_context` valid until callbacks have finished,
//! and destroy the context or server outside its callbacks.
typedef struct {
    wtf_ice_role_t role;                //!< Nomination role of the local endpoint.
    wtf_ice_socket_mode_t socket_mode;  //!< UDP binding policy. The default is per peer.
    const char* bind_address;  //!< Numeric local IP address, or NULL to bind to a wildcard.

    //! First UDP port in the inclusive range. Set both bounds to zero for an OS-assigned port.
    uint16_t port_min;

    //! Last UDP port in the inclusive range. Shared mode requires the same nonzero port in
    //! both bounds.
    uint16_t port_max;

    const char* stun_host;  //!< Optional STUN hostname or IP address. NULL gathers host candidates.
    uint16_t stun_port;     //!< STUN port. Zero selects 3478.

    //! Required callback for outgoing signaling.
    //! The callback receives the generation, the outgoing message, and `user_context`.
    void (*on_signal)(wtf_ice_t* ice, const wtf_ice_signal_t* signal, void* user_context);

    //! Optional callback for state changes.
    //! The callback receives the generation, its new state, the result of the transition,
    //! and `user_context`. A transition to `WTF_ICE_FAILED` carries an error result.
    void (*on_state)(wtf_ice_t* ice, wtf_ice_state_t state, wtf_result_t result,
                     void* user_context);

    void* user_context;  //!< Application pointer passed to the callbacks.

    //! Optional rules with unique interface types. Creation copies the rules.
    const wtf_ice_interface_rule_t* interface_rules;
    size_t interface_rule_count;  //!< Number of rules. Omitted types use the default.

    //! Maximum candidate pairs in the UDP checklist. Zero uses the RFC 8445 default of 100.
    uint16_t max_candidate_pairs;

    //! Optional callback when local candidate gathering starts or completes.
    void (*on_gathering_state)(wtf_ice_t* ice, wtf_ice_gathering_state_t state, void* user_context);
    //! Optional callback for a local gathering issue. The details are borrowed for the call.
    void (*on_gathering_error)(wtf_ice_t* ice, const wtf_ice_gathering_error_t* error,
                               void* user_context);
} wtf_ice_config_t;

//! @brief Create an ICE generation in `WTF_ICE_NEW`.
//!
//! Call wtf_ice_start() to open the binding and begin gathering.
//! @param[in] context Parent context. Keep it alive while operating on the generation.
//! @param[in] config Configuration and callbacks. The configuration strings are copied.
//! @param[out] ice Receives a retained generation on success and NULL on failure.
//!                 Release the reference with wtf_ice_unref().
//! @retval WTF_SUCCESS The generation was created.
//! @retval WTF_ERROR_INVALID_PARAMETER An argument or configuration is invalid.
//! @retval WTF_ERROR_INVALID_STATE The context is draining its ICE generations.
//! @retval WTF_ERROR_OUT_OF_MEMORY Allocation failed.
//! @retval WTF_ERROR_NOT_SUPPORTED The backend lacks the required ICE support.
//! @retval WTF_ERROR_INTERNAL The ICE runtime could not be initialized.
WTF_API wtf_result_t wtf_ice_create(wtf_context_t* context, const wtf_ice_config_t* config,
                                    wtf_ice_t** ice);

//! @brief Start gathering candidates and emit the initial description.
//!
//! For an inbound connection, call wtf_server_attach_ice() first. Resolving a configured STUN
//! hostname can block this call. Use the state callback to observe nomination or ICE failure.
//! @param[in] ice Generation in `WTF_ICE_NEW`.
//! @retval WTF_SUCCESS Gathering was started.
//! @retval WTF_ERROR_INVALID_PARAMETER The handle is NULL or its bind address is invalid.
//! @retval WTF_ERROR_INVALID_STATE The generation is already started or terminal.
//! @retval WTF_ERROR_ADDRESS_IN_USE No UDP port in the configured range is available.
//! @retval WTF_ERROR_NOT_FOUND No usable local candidate addresses were available.
//! @retval WTF_ERROR_OUT_OF_MEMORY The agent or an outgoing signaling message could not be
//! allocated.
//! @return Another error code if binding or starting the ICE agent fails.
WTF_API wtf_result_t wtf_ice_start(wtf_ice_t* ice);

//! @brief Apply a signaling message from the remote peer.
//!
//! Start the local generation before applying signals. Apply the remote description first and
//! then deliver candidates and the end marker in order. After nomination or the end marker,
//! candidates for the same username fragment are ignored.
//! @param[in] ice Started generation corresponding to the sender.
//! @param[in] signal Message and NUL-terminated strings, borrowed for this call.
//! @retval WTF_SUCCESS The message was applied or a late candidate was ignored.
//! @retval WTF_ERROR_INVALID_PARAMETER An argument, credential, or candidate is invalid.
//! @retval WTF_ERROR_INVALID_STATE The message arrived out of order, has a different username
//!                                 fragment, or the generation cannot accept signaling.
//! @retval WTF_ERROR_REJECTED The ICE agent rejected the signaling message.
WTF_API wtf_result_t wtf_ice_apply_remote_signal(wtf_ice_t* ice, const wtf_ice_signal_t* signal);

//! @brief Close a generation and shut down any QUIC connection still using it as its active path.
//!
//! Closure is asynchronous. Queued callbacks can still run after this call returns.
//! This call leaves the caller's reference intact.
//! @param[in] ice Generation to close. NULL is allowed.
WTF_API void wtf_ice_close(wtf_ice_t* ice);

//! @brief Acquire a reference to an ICE generation.
//! @param[in] ice Generation to retain. NULL is allowed.
//! @see wtf_ice_unref()
WTF_API void wtf_ice_ref(wtf_ice_t* ice);

//! @brief Release one reference to an ICE generation.
//!
//! Use wtf_ice_close() to stop the generation itself.
//! @param[in] ice Generation to release. NULL is allowed.
WTF_API void wtf_ice_unref(wtf_ice_t* ice);

//! @brief Attach an ICE generation to a server for inbound QUIC connections.
//!
//! The server must be listening and share the generation's context. Attach before calling
//! wtf_ice_start().
//! @param[in] server Listening server.
//! @param[in] ice Unattached generation in `WTF_ICE_NEW` with role `WTF_ICE_CONTROLLED`.
//! @retval WTF_SUCCESS The generation was attached.
//! @retval WTF_ERROR_INVALID_PARAMETER An argument, role, or context is invalid.
//! @retval WTF_ERROR_INVALID_STATE The server is not listening or the generation is unavailable.
WTF_API wtf_result_t wtf_server_attach_ice(wtf_server_t* server, wtf_ice_t* ice);

//! @brief Create a WebTransport client that dials over a nominated ICE path.
//!
//! The URL supplies the TLS hostname and HTTP authority. The nominated pair supplies the UDP
//! endpoints. Call wtf_client_open() to start a session.
//! @param[in] context Parent context, which must own the ICE generation.
//! @param[in] config WebTransport client configuration, including its HTTPS URL.
//! @param[in] ice Unattached generation in `WTF_ICE_COMPLETED` with role `WTF_ICE_CONTROLLING`.
//!                The created client retains its own reference.
//! @param[out] client Receives the client on success and NULL on failure.
//!                    Destroy the client with wtf_client_destroy().
//! @retval WTF_SUCCESS The client was created.
//! @retval WTF_ERROR_INVALID_PARAMETER An argument, role, context, or configuration is invalid.
//! @retval WTF_ERROR_INVALID_STATE The generation is unavailable or the context already owns a
//!                                 client.
//! @return Another error code from wtf_client_create() if client setup fails.
WTF_API wtf_result_t wtf_client_create_ice(wtf_context_t* context,
                                           const wtf_client_config_t* config, wtf_ice_t* ice,
                                           wtf_client_t** client);

//! @brief Get the ICE generation associated with an inbound WebTransport CONNECT request.
//! @param[in] request Request supplied to the server's connection validator.
//! @param[out] ice Receives a retained generation on success. Release it with wtf_ice_unref().
//! @retval WTF_SUCCESS The request has an associated ICE generation.
//! @retval WTF_ERROR_NOT_FOUND No generation is associated with the request.
//! @retval WTF_ERROR_INVALID_PARAMETER An argument is NULL.
WTF_API wtf_result_t wtf_connection_request_get_ice(const wtf_connection_request_t* request,
                                                    wtf_ice_t** ice);

//! @brief Prepare a replacement generation for the session's underlying QUIC connection.
//!
//! Prepare a generation on each endpoint, then call wtf_ice_start() and exchange its signals.
//! The server reuses its existing binding. The client opens a dedicated binding when the new
//! generation starts. The active path continues carrying traffic during preparation.
//! @param[in] session Session on a connection with an active ICE path.
//! @param[in] config Replacement settings. Use the role for this endpoint.
//! @param[out] next_ice Receives a retained generation on success. Release it with wtf_ice_unref().
//! @retval WTF_SUCCESS The replacement generation was prepared.
//! @retval WTF_ERROR_INVALID_PARAMETER An argument, role, or configuration is invalid.
//! @retval WTF_ERROR_INVALID_STATE No active ICE path is available or a replacement is pending.
//! @return Another error code from wtf_ice_create() if the replacement cannot be created.
WTF_API wtf_result_t wtf_session_prepare_ice_migration(
    wtf_session_t* session, const wtf_ice_config_t* config, wtf_ice_t** next_ice);

//! @brief Submit QUIC path validation for a nominated client replacement.
//!
//! Enable migration on both endpoints and keep the server's UDP endpoint stable. Successful
//! validation activates the replacement on the existing QUIC connection. Observe the outcome
//! through `WTF_SESSION_EVENT_ICE_MIGRATION_COMPLETE`. That event can arrive on the ICE worker or
//! the QUIC callback thread. Its replacement handle is borrowed for the duration of the callback.
//! @param[in] client Client that owns the existing connection.
//! @param[in] next_ice Replacement prepared for this connection and in `WTF_ICE_COMPLETED`.
//! @retval WTF_SUCCESS Validation was submitted. The session event reports the outcome.
//! @retval WTF_ERROR_INVALID_PARAMETER An argument is NULL or the contexts differ.
//! @retval WTF_ERROR_INVALID_STATE The generation is not a ready replacement for this client.
//! @return Another error code if the QUIC backend refuses the probe.
WTF_API wtf_result_t wtf_client_migrate_ice(wtf_client_t* client, wtf_ice_t* next_ice);

//! @brief Cancel a prepared ICE handoff.
//!
//! Canceling before a probe is submitted closes the replacement. If a submitted probe races
//! with cancellation, use `WTF_SESSION_EVENT_ICE_MIGRATION_COMPLETE` to determine the outcome.
//! @param[in] session Session on the connection that owns the replacement.
//! @param[in] next_ice Prepared replacement to cancel.
//! @retval WTF_SUCCESS The replacement was closed or cancellation was requested.
//! @retval WTF_ERROR_INVALID_PARAMETER An argument, connection, or context is invalid.
//! @retval WTF_ERROR_INVALID_STATE The generation is no longer a pending replacement.
WTF_API wtf_result_t wtf_session_cancel_ice_migration(wtf_session_t* session, wtf_ice_t* next_ice);

//! @brief Parse a direct UDP candidate in the same format as remote signaling.
//! @param[in] candidate NUL-terminated RFC 8839 candidate attribute.
//! @param[out] info Receives the decoded address, foundation, type, and priority on success.
//! @retval WTF_SUCCESS The candidate was decoded.
//! @retval WTF_ERROR_INVALID_PARAMETER The candidate is malformed or outside the direct UDP
//! profile.
WTF_API wtf_result_t wtf_ice_parse_candidate(const char* candidate, wtf_ice_candidate_t* info);

//! @brief Read the current connectivity and gathering states for a generation.
//! @param[in] ice Generation to inspect.
//! @param[out] status Receives the snapshot, including a typed terminal reason if present.
//! @retval WTF_SUCCESS The snapshot was copied.
//! @retval WTF_ERROR_INVALID_PARAMETER An argument is NULL.
WTF_API wtf_result_t wtf_ice_get_status(wtf_ice_t* ice, wtf_ice_status_t* status);

//! @brief Read the nominated pair of one generation, including a prepared replacement.
//! @param[in] ice Generation to inspect.
//! @param[out] pair Receives a snapshot that remains valid after the call.
//! @retval WTF_SUCCESS The nominated pair was copied.
//! @retval WTF_ERROR_INVALID_PARAMETER An argument is NULL.
//! @retval WTF_ERROR_NOT_FOUND The generation has no usable nominated pair.
WTF_API wtf_result_t wtf_ice_get_nominated_pair(wtf_ice_t* ice, wtf_ice_pair_info_t* pair);

//! @brief Read the ICE pair carrying a session, including while a replacement is being checked.
//! @param[in] session Session to inspect.
//! @param[out] pair Receives the active pair snapshot.
//! @retval WTF_SUCCESS The active pair was copied.
//! @retval WTF_ERROR_INVALID_PARAMETER An argument is NULL.
//! @retval WTF_ERROR_NOT_FOUND The session has no active ICE path.
WTF_API wtf_result_t wtf_session_get_ice_path(wtf_session_t* session, wtf_ice_pair_info_t* pair);

//! @brief Read STUN statistics for a generation, including before WebTransport opens.
//! @param[in] ice Generation to inspect.
//! @param[out] stats Receives the counters and timing samples. Counters survive terminal failure.
//! @retval WTF_SUCCESS The statistics were copied.
//! @retval WTF_ERROR_INVALID_PARAMETER An argument is NULL.
WTF_API wtf_result_t wtf_ice_get_stats(wtf_ice_t* ice, wtf_ice_stats_t* stats);

//! @brief Read the local interface of a nominated generation.
//!
//! This can inspect a replacement before it becomes the session's active path.
//! @param[in] ice Generation in `WTF_ICE_COMPLETED`.
//! @param[out] info Receives the best-effort interface information on success.
//! @retval WTF_SUCCESS Interface information was read. The index or type may be unknown.
//! @retval WTF_ERROR_INVALID_PARAMETER An argument is NULL.
//! @retval WTF_ERROR_INVALID_STATE The generation has no nominated pair available.
WTF_API wtf_result_t wtf_ice_get_local_interface(wtf_ice_t* ice, wtf_interface_info_t* info);

//! @brief Read the local interface of the session's active QUIC path.
//!
//! This works for both ICE and direct connections. For ICE, it reports the active generation
//! while a replacement is being prepared or validated.
//! @param[in] session Session whose path is queried.
//! @param[out] info Receives the best-effort interface information on success.
//! @retval WTF_SUCCESS Interface information was read. The index or type may be unknown.
//! @retval WTF_ERROR_INVALID_PARAMETER An argument is NULL.
//! @retval WTF_ERROR_INVALID_STATE The session has no available connection.
//! @return Another error code if the active local address could not be read.
WTF_API wtf_result_t wtf_session_get_local_interface(wtf_session_t* session,
                                                     wtf_interface_info_t* info);

#ifdef __cplusplus
}
#endif

#endif  // WTF_ICE_H
