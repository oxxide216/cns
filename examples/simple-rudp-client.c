#include <stdio.h>

#include "cns/rudp.h"

#define SERVER_ADDRESS "127.0.0.1"
#define SERVER_PORT    2160

CnsResult connected(CnsCtx *ctx, CnsRudpConnection *connection) {
  (void) ctx;

  printf("[INFO] Connected to server %s!\n", cns_rudp_get_connection_address(connection));

  return CnsResultOk;
}

CnsResult data(CnsCtx *ctx, CnsRudpConnection *connection, unsigned char *data, unsigned long data_len) {
  (void) ctx;
  (void) connection;

  printf("[INFO] Received \"%.*s\" from server\n", (i32) data_len, data);

  return CnsResultOk;
}

void disconnected(CnsCtx *ctx, CnsRudpConnection *connection) {
  (void) ctx;

  printf("[INFO] Disconnected from server %s\n", cns_rudp_get_connection_address(connection));
}

int main(void) {
  CnsCtx *cns = cns_create();
  cns_rudp_init(cns, 15);

  CnsRudpConnectInfo connect_info = {
    .receive_timeout = 15,
    .connected_cb = connected,
    .data_cb = data,
    .disconnected_cb = disconnected,
  };
  CnsRudpConnection *connection = cns_rudp_connect(cns, SERVER_ADDRESS, SERVER_PORT, &connect_info);
  if (!connection) {
    fprintf(stderr, "[ERROR] Failed to connect to server\n");
    return 1;
  }

  cns_run(cns);

  cns_rudp_destroy(cns);
  cns_destroy(cns);

  return 0;
}
