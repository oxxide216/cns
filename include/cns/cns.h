#ifndef CNS_H
#define CNS_H

#include "shl/shl-defs.h"

typedef enum {
  CnsErrorOk = 0,
  CnsErrorCouldNotCreateSocket,
  CnsErrorCouldNotBind,
  CnsErrorCouldNotListen,
  CnsErrorInvalidAddress,
  CnsErrorCouldNotConnect,
  CnsErrorProtoNotSupported,
  CnsErrorCouldNotResolve,
  CnsErrorCouldNotPerformHandshake,
  CnsErrorInvalidCertificate,
  CnsErrorInvalidKey,
  CnsErrorServerShouldBeTLSFromTheBeginning,
} CnsError;

typedef enum {
  CnsResultOk = 0,
  CnsResultNotOk,
} CnsResult;

typedef enum {
  CnsProtoTCP = 0,
  CnsProtoUDP,
  CnsProtoUnix,
  CnsProtoTLS,
} CnsProto;

typedef struct CnsCtx CnsCtx;
typedef struct CnsConnection CnsConnection;
typedef struct CnsUdpDest CnsUdpDest;
typedef struct CnsTimer CnsTimer;

// If any of these functions returns CnsResultNotOk, close the connection (or stop the timer)
typedef CnsResult (*CnsConnectedCallback)(CnsCtx *ctx, CnsConnection *connection);
typedef CnsResult (*CnsConnectionDataCallback)(CnsCtx *ctx, CnsConnection *connection, u8 *data, u64 data_len);
typedef CnsResult (*CnsAddrDataCallback)(CnsCtx *ctx, const char *addr, u16 port, u8 *data, u64 data_len);
typedef void      (*CnsDisconnectedCallback)(CnsCtx *ctx, CnsConnection *connection);
typedef CnsResult (*CnsTimerCallback)(CnsCtx *ctx, CnsTimer *timer);

typedef struct {
  u8  *data;
  u32  len;
} CnsBytes;

typedef struct {
  CnsProto                  proto;                // Is ignored by cns_unix_listen
  u32                       receive_timeout;
  CnsConnectedCallback      connected_cb;         // For UDP, called when packet from new
                                                  // client is received for the first time,
                                                  // before data_cb
  CnsConnectionDataCallback data_cb;
  CnsDisconnectedCallback   disconnected_cb;      // Unused with UDP
  CnsBytes                  cert;                 // TLS only
  CnsBytes                  key;                  // TLS only
  bool                      do_not_reuse_address;
  const char                *interface;           // NULL uses default routing
} CnsListenInfo;

typedef struct {
  u32                       receive_timeout;
  CnsConnectedCallback      connected_cb;
  CnsConnectionDataCallback data_cb;
  CnsDisconnectedCallback   disconnected_cb;
  const char                *interface;
} CnsTcpConnectInfo;

typedef struct {
  u32                 receive_timeout; // Client only
  CnsAddrDataCallback data_cb;         // Client only
  const char                *interface;
} CnsUdpInitInfo;

typedef struct {
  u32                       receive_timeout;
  CnsConnectedCallback      connected_cb;
  CnsConnectionDataCallback data_cb;
  CnsDisconnectedCallback   disconnected_cb;
} CnsUnixConnectInfo;

typedef struct {
  u32                       receive_timeout;
  CnsConnectedCallback      connected_cb;
  CnsConnectionDataCallback data_cb;
  CnsDisconnectedCallback   disconnected_cb;
  const char                *interface;
} CnsTlsConnectInfo;

#ifdef __cplusplus
extern "C" {
#endif

// Context basics
CnsCtx *cns_create(void);
// Return value: stop = 0, continue = 1
int     cns_step(CnsCtx *ctx, u32 delay_ms);
void    cns_run(CnsCtx *ctx);
void    cns_stop(CnsCtx *ctx);
void    cns_destroy(CnsCtx *ctx);

// Common networking (TCP, UDP and TLS)
CnsError cns_resolve(const char *host_name, CnsProto proto,
                     char *out_addr, u32 out_addr_len);
CnsError cns_listen(CnsCtx *ctx, u16 port, CnsListenInfo *info);
// Unix
CnsError cns_unix_listen(CnsCtx *ctx, const char *path, CnsListenInfo *info);
// Common networking (TCP, UDP, Unix and TLS)
void     cns_close(CnsCtx *ctx, CnsConnection *connection);
// TCP
CnsError cns_tcp_connect(CnsCtx *ctx, const char *addr, u16 port,
                         CnsTcpConnectInfo *info, CnsConnection **out);
bool     cns_tcp_send(CnsConnection *connection, u8 *data, u64 data_len);
// UDP
CnsError    cns_udp_init(CnsCtx *ctx, CnsUdpInitInfo *info);
void        cns_udp_enable_broadcast_send(CnsCtx *ctx);
void        cns_udp_enable_multicast_receive(CnsCtx *ctx, char *group);
CnsUdpDest *cns_udp_create_dest(CnsCtx *ctx, const char *addr, u16 port);
bool        cns_udp_send(CnsUdpDest *dest, u8 *data, u64 data_len);
void        cns_udp_destroy_dest(CnsUdpDest *dest);
// Unix
CnsError cns_unix_connect(CnsCtx *ctx, const char *path,
                          CnsUnixConnectInfo *info,
                          CnsConnection **out);
bool     cns_unix_send(CnsConnection *connection, u8 *data, u64 data_len);
// TLS
CnsError cns_tls_connect(CnsCtx *ctx, const char *host_name, u16 port,
                         CnsTlsConnectInfo *info, CnsConnection **out);
bool     cns_tls_send(CnsConnection *connection, u8 *data, u64 data_len);
CnsError cns_tls_enable(CnsCtx *ctx, CnsConnection *connection, const char *host_name);
  // Timers
// repeat_timeout_ms == 0 means no repeating
CnsTimer *cns_start_timer(CnsCtx *ctx, u64 start_timeout_ms,
                          u64 repeat_timeout_ms, CnsTimerCallback tick_cb);
void      cns_stop_timer(CnsTimer *timer);

// Common getters and setters
void           *cns_get_user_data(CnsCtx *ctx);
void            cns_set_user_data(CnsCtx *ctx, void *user_data);
void           *cns_get_connection_user_data(CnsConnection *connection);
void            cns_set_connection_user_data(CnsConnection *connection, void *user_data);
char           *cns_get_connection_address(CnsConnection *connection);
unsigned short  cns_get_connection_port(CnsConnection *connection);
void           *cns_get_timer_user_data(CnsTimer *timer);
void            cns_set_timer_user_data(CnsTimer *timer, void *user_data);
// UDP-related getters
CnsUdpDest     *cns_udp_get_connection_dest(CnsConnection *connection);
char           *cns_udp_get_dest_address(CnsUdpDest *dest);
unsigned short  cns_udp_get_dest_port(CnsUdpDest *dest);
// Unix-only getters
void            cns_get_original_dst(CnsConnection *connection,
                                     u8 address[4], u16 *port);
void            cns_get_original_dst_str(CnsConnection *connection, char *address,
                                         u32 address_len, u16 *port);

// Utils
char *cns_get_error_str(CnsError error);
u64 cns_toggle_net_ord_u64(u64 value);
u32 cns_toggle_net_ord_u32(u32 value);
u16 cns_toggle_net_ord_u16(u16 value);

#ifdef __cplusplus
}
#endif

#endif // CNS_H
