#ifndef CNS_RUDP_H
#define CNS_RUDP_H

#include "cns.h"

typedef struct CnsRudpConnection CnsRudpConnection;

// If any of these functions returns CnsResultNotOk, close the connection (or stop the timer)
typedef CnsResult (*CnsRudpConnectedCallback)(CnsCtx *ctx, CnsRudpConnection *connection);
typedef CnsResult (*CnsRudpDataCallback)(CnsCtx *ctx, CnsRudpConnection *connection, u8 *data, u64 data_len);
typedef void      (*CnsRudpDisconnectedCallback)(CnsCtx *ctx, CnsRudpConnection *connection);

typedef struct {
  u32                         receive_timeout;
  CnsRudpConnectedCallback    connected_cb;         // Called when packet from new
                                                    // client is received for the first time,
                                                    // before data_cb
  CnsRudpDataCallback         data_cb;
  CnsRudpDisconnectedCallback disconnected_cb;
  bool                        do_not_reuse_address;
} CnsRudpListenInfo;

typedef struct {
  u32                         receive_timeout;
  CnsRudpConnectedCallback    connected_cb;
  CnsRudpDataCallback         data_cb;
  CnsRudpDisconnectedCallback disconnected_cb;
} CnsRudpConnectInfo;

#ifdef __cplusplus
extern "C" {
#endif

CnsError           cns_rudp_init(CnsCtx *ctx, u32 receive_timeout);
void               cns_rudp_destroy(CnsCtx *ctx);

CnsError           cns_rudp_listen(CnsCtx *ctx, u16 port, CnsRudpListenInfo *info);
CnsRudpConnection *cns_rudp_connect(CnsCtx *ctx, const char *addr, u16 port, CnsRudpConnectInfo *info);
bool               cns_rudp_send(CnsRudpConnection *connection, u8 *data, u64 data_len);


void           *cns_rudp_get_user_data(CnsCtx *ctx);
void            cns_rudp_set_user_data(CnsCtx *ctx, void *user_data);
void           *cns_rudp_get_connection_user_data(CnsRudpConnection *connection);
void            cns_rudp_set_connection_user_data(CnsRudpConnection *connection, void *user_data);
char           *cns_rudp_get_connection_address(CnsRudpConnection *connection);
u16  cns_rudp_get_connection_port(CnsRudpConnection *connection);

#ifdef __cplusplus
}
#endif

#endif // CNS_RUDP_H
