# ICE API

Build with `WTF_EXPERIMENTAL_ICE=ON` and bundled MsQuic. Link libwtf and include
[`wtf_ice.h`](../include/wtf_ice.h) for the API reference. ICE finds a direct UDP
path for WebTransport. Your application supplies the signaling channel.

## Start ICE on both peers

Create one ICE handle per peer connection. The client nominates the path. On
the server, pass a listening `wtf_server_t` from the same context. The example
uses your `send_signal` and `ice_state_changed` callbacks.

```c
wtf_result_t start_ice(wtf_context_t* context, wtf_server_t* server,
                       void* peer, wtf_ice_t** ice)
{
    wtf_ice_config_t config = {
        .role = WTF_ICE_CONTROLLING,
        .stun_host = "stun.cloudflare.com",
        .on_signal = send_signal,
        .on_state = ice_state_changed,
        .user_context = peer,
    };
    if (server) {
        config.role = WTF_ICE_CONTROLLED;
    }

    wtf_result_t result = wtf_ice_create(context, &config, ice);
    if (result != WTF_SUCCESS) {
        return result;
    }
    if (server) {
        result = wtf_server_attach_ice(server, *ice);
    }
    if (result == WTF_SUCCESS) {
        result = wtf_ice_start(*ice);
    }
    if (result != WTF_SUCCESS) {
        wtf_ice_close(*ice);
        wtf_ice_unref(*ice);
        *ice = NULL;
    }
    return result;
}
```

`stun_host = NULL` gathers local addresses only. By default each peer gets a
dedicated UDP socket and the OS picks the port. Set `port_min` and `port_max`
to restrict allocation. For a shared server port, use `WTF_ICE_SHARED_SOCKET`
and set both bounds to that port.

## Exchange signaling messages

Send the `type` and `ufrag` from every `on_signal` callback. Include `password`
for `WTF_ICE_DESCRIPTION` and `candidate` for `WTF_ICE_CANDIDATE`. The
`WTF_ICE_END_OF_CANDIDATES` message needs no payload. Use an authenticated,
encrypted channel and keep ICE credentials out of logs.

Deliver each message once, in order, to `wtf_ice_apply_remote_signal` on the
matching remote handle. Queue incoming messages until that handle has started.
Copy any callback data you need after the callback returns. For example, apply a
decoded candidate like this:

```c
wtf_ice_signal_t signal = {
    .type = WTF_ICE_CANDIDATE,
    .ufrag = remote_ufrag,
    .candidate = candidate_line,
};
wtf_result_t result = wtf_ice_apply_remote_signal(ice, &signal);
```

## Open WebTransport

When the client's state callback reports `WTF_ICE_COMPLETED`, open a session
using your usual WebTransport client config. Keep processing trickle signaling
while the session opens. The config's HTTPS URL supplies the TLS hostname and
HTTP authority. ICE supplies the UDP endpoints.

```c
wtf_client_t* client;
wtf_session_t* session;
wtf_result_t result = wtf_client_create_ice(context, &client_config, ice, &client);
if (result == WTF_SUCCESS) {
    result = wtf_client_open(client, &session);
}
```

Wait for `WTF_SESSION_EVENT_CONNECTED` before sending. In the server's
connection validator, `wtf_connection_request_get_ice` identifies the ICE
handle for the request. Release that reference with `wtf_ice_unref`.

Release the session with `wtf_session_unref` when done. Close and release your
ICE handles with `wtf_ice_close` and `wtf_ice_unref`. Keep callback context
alive until callbacks finish, and destroy the context outside its callbacks.

## Inspect the path

- Outgoing candidate signals include `candidate_info` with address, type and
  priority. Use `wtf_ice_parse_candidate` to read those fields from a received
  candidate string.
- `wtf_ice_get_nominated_pair` gives the selected candidates and priorities for
  one ICE handle. `wtf_session_get_ice_path` gives the path carrying traffic.
  Use `local_endpoint` for the actual local UDP source. The local candidate can
  contain a public address learned through STUN.
- `wtf_ice_get_status` gives gathering state, connectivity state, and failure
  reason. `on_gathering_error` reports discovery errors while checks can carry on.
- `wtf_ice_get_stats` gives check and consent counts, STUN RTT, and consent age.
  A missing timing sample is `WTF_ICE_STAT_UNAVAILABLE`.

## Choose interfaces

Set rules on the ICE config before creating the handle. `AVOID` keeps an
interface available at lower priority. `EXCLUDE` removes it from gathering and
checks. `bind_address` selects one exact local IP.

```c
const wtf_ice_interface_rule_t rules[] = {
    {WTF_INTERFACE_ETHERNET, WTF_ICE_INTERFACE_PREFER},
    {WTF_INTERFACE_CELLULAR, WTF_ICE_INTERFACE_AVOID},
};
config.interface_rules = rules;
config.interface_rule_count = sizeof(rules) / sizeof(rules[0]);
```

## Move a live session to a new client path

Enable `.enable_migration` on both WebTransport configs. Call
`wtf_session_prepare_ice_migration` on both endpoints, then start and exchange
signals for the replacement handles. The server keeps its UDP endpoint. The
existing path carries traffic while the replacement runs its checks.

Once the client's replacement reaches `WTF_ICE_COMPLETED`, call
`wtf_client_migrate_ice(client, next_ice)`. Read the result from
`WTF_SESSION_EVENT_ICE_MIGRATION_COMPLETE`. A successful validation moves the
existing session and streams. If validation fails, traffic can stay on the old
path while it remains usable. If the server's reachable endpoint changes, open
a fresh session.

The wire and API tests cite the RFC sections they exercise.
[Wire tests](../tests/spec/test_ice.cc) · [API tests](../tests/ice/conformance.cc)

The current MsQuic patch requires `PATH_RESPONSE` to arrive on the probed path.
[RFC 9000 §8.2.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.2.3)
