// TODO: heartbeat

#include <limits.h>

#include "cns/rudp.h"
#include "shl/shl-defs.h"

#define CNS_RUDP_ACTUALLY_RELIABLE

#define SENT_BUFFER_CAP                16
#define ROBUSTNESS_FACTOR              10
#define INITIAL_RETRANSMISSION_TIMEOUT 1000
#define RETRANSMISSION_TIMEOUT_FACTOR  2
#define MAX_RETRANSMISSIONS_COUNT      3
#define HEART_BEAT_TIMEOUT             10000

#ifndef CNS_RUDP_ACTUALLY_RELIABLE
static bool cns_udp_send_doppelganger(CnsUdpDest *dest, u8 *data, u64 data_len) {
  if ((f32) rand() / RAND_MAX <= 0.4)
    return true;
  return cns_udp_send(dest, data, data_len);
}

#define cns_udp_send cns_udp_send_doppelganger
#endif

typedef Da(CnsRudpConnection *) CnsRudpConnections;

typedef struct {
  CnsRudpConnectedCallback     connected_cb;
  CnsRudpDataCallback          data_cb;
  CnsRudpDisconnectedCallback  disconnected_cb;
  void                        *user_data;
  CnsRudpConnections           connections;
} RudpCtx;

typedef Da(u8) Bytes;

typedef struct {
  CnsRudpConnection *connection;
  u64                index;
  u8                *data;
  u32                len;
  CnsTimer          *retransmission_timer;
  u32                retransmissions_count;
} SentMessage;

struct CnsRudpConnection {
  CnsRudpConnectedCallback     connected_cb;
  CnsRudpDataCallback          data_cb;
  CnsRudpDisconnectedCallback  disconnected_cb;
  CnsCtx                      *ctx;
  CnsUdpDest                  *dest;
  CnsConnection               *internal;
  CnsTimer                    *heart_beat_timer;
  void                        *user_data;
  bool                         received_ping;
  bool                         received_pong;
  Bytes                        send_buffer;
  Bytes                        receive_buffer;
  u64                          send_counter;
  u64                          receive_counter;
  SentMessage                 *sent_buffer[SENT_BUFFER_CAP];
  u32                          sent_buffer_len;
  bool                         owns_dest;
  bool                         received_heart_beat_pong;
};

typedef enum {
  PacketKindPing = 0,
  PacketKindPong,
  PacketKindHBPing,
  PacketKindHBPong,
  PacketKindData,
  PacketKindAck,
  PacketKindLost,
} PacketKind;

typedef struct {
  PacketKind kind;
  union {
    struct {
      u64 index;
      u64 size;
    } data;
    struct {
      u64 index;
    } ack;
    struct {
      u64 from;
      u64 len;
    } lost;
  } as;
} PacketHeader;

typedef enum {
  DecodingResultOk = 0,
  DecodingResultNotEnoughData,
  DecodingResultFail,
} DecodingResult;

static u64 align(u64 value, u64 base) {
  if (value % base == 0)
    return value;
  return value + base - value % base;
}

static void bytes_align(Bytes *buffer, u32 alignment) {
  for (u32 i = buffer->len; i < align(buffer->len, alignment); ++i)
    DA_APPEND(*buffer, 0);
}

static void encode_u64(Bytes *buffer, u64 value) {
  u64 net_value = cns_toggle_net_ord_u64(value);
  for (u32 i = 0; i < sizeof(u64); ++i)
    DA_APPEND(*buffer, ((u8 *) &net_value)[i]);
}

static void encode_packet_header(Bytes *buffer, PacketHeader *header) {
  u8 kind = header->kind;
  DA_APPEND(*buffer, kind);

  switch (header->kind) {
  case PacketKindPing:   break;
  case PacketKindPong:   break;
  case PacketKindHBPing: break;
  case PacketKindHBPong: break;

  case PacketKindData: {
    bytes_align(buffer, sizeof(u64));
    encode_u64(buffer, header->as.data.index);
    encode_u64(buffer, header->as.data.size);
  } break;

  case PacketKindAck: {
    bytes_align(buffer, sizeof(u64));
    encode_u64(buffer, header->as.ack.index);
  } break;

  case PacketKindLost: {
    bytes_align(buffer, sizeof(u64));
    encode_u64(buffer, header->as.lost.from);
    encode_u64(buffer, header->as.lost.len);
  } break;
  }
}

static bool decode_alignment(u8 *data_begin, u8 **data, u64 *len, u32 alignment) {
  u32 diff = *data - data_begin;
  u32 aligned_diff = align(diff, alignment) - diff;

  if (*len < aligned_diff)
    return false;

  *data += aligned_diff;
  *len -= aligned_diff;

  return true;
}

static bool decode_u64(u8 **data, u64 *len, u64 *value) {
  if (*len < sizeof(*value))
    return false;

  *value = cns_toggle_net_ord_u64(*(u64 *) *data);
  *data += sizeof(*value);
  *len -= sizeof(*value);

  return true;
}

static DecodingResult decode_packet_header(PacketHeader *header, u8 **data, u64 *len) {
  if (*len < sizeof(u8))
    return DecodingResultNotEnoughData;

  u8 *data_begin = *data;

  header->kind = (*data)[0];
  ++*data;
  --*len;

  switch (header->kind) {
  case PacketKindPing:   return DecodingResultOk;
  case PacketKindPong:   return DecodingResultOk;
  case PacketKindHBPing: return DecodingResultOk;
  case PacketKindHBPong: return DecodingResultOk;

  case PacketKindData: {
    if (!decode_alignment(data_begin, data, len, sizeof(u64)))
      return DecodingResultNotEnoughData;
    if (!decode_u64(data, len, &header->as.data.index))
      return DecodingResultNotEnoughData;
    if (!decode_u64(data, len, &header->as.data.size))
      return DecodingResultNotEnoughData;

    if (*len < header->as.data.size)
      return DecodingResultNotEnoughData;

    return DecodingResultOk;
  } break;

  case PacketKindAck: {
    if (!decode_alignment(data_begin, data, len, sizeof(u64)))
      return DecodingResultNotEnoughData;
    if (!decode_u64(data, len, &header->as.ack.index))
      return DecodingResultNotEnoughData;

    return DecodingResultOk;
  } break;

  case PacketKindLost: {
    if (!decode_alignment(data_begin, data, len, sizeof(u64)))
      return DecodingResultNotEnoughData;
    if (!decode_u64(data, len, &header->as.lost.from))
      return DecodingResultNotEnoughData;
    if (!decode_u64(data, len, &header->as.lost.len))
      return DecodingResultNotEnoughData;

    return DecodingResultOk;
  } break;
  }

  return DecodingResultFail;
}

static void sent_message_destroy(SentMessage *message) {
  free(message->data);
  if (message->retransmission_timer)
    cns_stop_timer(message->retransmission_timer);
  free(message);
}

static void connection_destroy(CnsRudpConnection *connection) {
  RudpCtx *rudp = cns_get_user_data(connection->ctx);

  for (u32 i = 0; i < rudp->connections.len; ++i) {
    if (rudp->connections.items[i] == connection) {
      DA_REMOVE_AT(rudp->connections, i);
      break;
    }
  }

  if (connection->received_pong)
    connection->disconnected_cb(connection->ctx, connection);
  if (connection->internal)
    cns_close(connection->ctx, connection->internal);
  if (connection->heart_beat_timer)
    cns_stop_timer(connection->heart_beat_timer);
  if (connection->owns_dest)
    cns_udp_destroy_dest(connection->dest);
  if (connection->send_buffer.items)
    free(connection->send_buffer.items);
  if (connection->receive_buffer.items)
    free(connection->receive_buffer.items);
  for (u32 i = 0; i < connection->sent_buffer_len; ++i)
    sent_message_destroy(connection->sent_buffer[i]);
  free(connection);
}

static bool generic_on_data(CnsCtx *ctx, CnsRudpConnection *connection,
                            u8 *data, u64 data_len) {
  bytes_align(&connection->receive_buffer, sizeof(void *));
  for (u32 i = 0; i < data_len; ++i)
    DA_APPEND(connection->receive_buffer, data[i]);

  while (connection->receive_buffer.len > 0) {
    data = (u8 *) align((u64) connection->receive_buffer.items, sizeof(void *));
    data_len =
      connection->receive_buffer.len - (data - connection->receive_buffer.items);

    PacketHeader header;
    DecodingResult result = decode_packet_header(&header, &data, &data_len);
    if (result == DecodingResultNotEnoughData)
      break;
    else if (result == DecodingResultFail)
      return false;

    switch (header.kind) {
    case PacketKindPing: {
      if (!connection->received_ping) {
        connection->received_ping = true;
        if (connection->received_pong)
          if (connection->connected_cb(ctx, connection) != CnsResultOk)
            return false;
        PacketHeader new_header = {
          .kind = PacketKindPong,
        };
        connection->send_buffer.len = 0;
        encode_packet_header(&connection->send_buffer, &new_header);
        for (u32 i = 0; i < ROBUSTNESS_FACTOR; ++i)
          cns_udp_send(connection->dest, connection->send_buffer.items, connection->send_buffer.len);
      }
    } break;

    case PacketKindPong: {
      if (!connection->received_pong) {
        connection->received_pong = true;
        if (connection->connected_cb(ctx, connection) != CnsResultOk)
          return false;
      }
    } break;

    case PacketKindHBPing: {
      PacketHeader new_header = {
        .kind = PacketKindHBPong,
      };
      connection->send_buffer.len = 0;
      encode_packet_header(&connection->send_buffer, &new_header);
      for (u32 i = 0; i < ROBUSTNESS_FACTOR; ++i)
        cns_udp_send(connection->dest, connection->send_buffer.items, connection->send_buffer.len);
    } break;

    case PacketKindHBPong: {
      connection->received_heart_beat_pong = true;
    } break;

    case PacketKindData: {
      if (header.as.data.index == connection->receive_counter + 1) {
        if (connection->data_cb(ctx, connection, data, header.as.data.size) != CnsResultOk)
          return false;
        ++connection->receive_counter;
        PacketHeader new_header = {
          .kind = PacketKindAck,
          .as = {
            .ack = {
              .index = header.as.data.index,
            },
          },
        };
        connection->send_buffer.len = 0;
        encode_packet_header(&connection->send_buffer, &new_header);
        cns_udp_send(connection->dest, connection->send_buffer.items, connection->send_buffer.len);
      } else if (header.as.data.index > connection->receive_counter + 1) {
        PacketHeader new_header = {
          .kind = PacketKindLost,
          .as = {
            .lost = {
              .from = connection->receive_counter + 1,
              .len = header.as.data.index - connection->receive_counter,
            },
          },
        };
        connection->send_buffer.len = 0;
        encode_packet_header(&connection->send_buffer, &new_header);
        cns_udp_send(connection->dest, connection->send_buffer.items, connection->send_buffer.len);
      } else {
        PacketHeader new_header = {
          .kind = PacketKindAck,
          .as = {
            .ack = {
              .index = header.as.data.index,
            },
          },
        };
        connection->send_buffer.len = 0;
        encode_packet_header(&connection->send_buffer, &new_header);
        cns_udp_send(connection->dest, connection->send_buffer.items, connection->send_buffer.len);
      }

      data += header.as.data.size;
      data_len -= header.as.data.size;
    } break;

    case PacketKindAck: {
      for (u32 i = 0; i < connection->sent_buffer_len; ++i) {
        SentMessage *message = connection->sent_buffer[i];
        if (message->index == header.as.ack.index) {
          sent_message_destroy(message);
          --connection->sent_buffer_len;
          memmove(connection->sent_buffer + i,
                  connection->sent_buffer + i + 1,
                  (connection->sent_buffer_len - i) *
                  sizeof(*connection->sent_buffer));
          break;
        }
      }
    } break;

    case PacketKindLost: {
      for (u32 i = 0; i < connection->sent_buffer_len; ++i) {
        SentMessage *message = connection->sent_buffer[i];
        if (header.as.lost.from <= message->index &&
            message->index < header.as.lost.from + header.as.lost.len)
          cns_udp_send(connection->dest, message->data, message->len);
      }
    } break;
    }

    memmove(connection->receive_buffer.items, data, data_len);
    connection->receive_buffer.len = data_len;
  }

  return true;
}

#include <stdio.h>

static CnsResult on_heart_beat_tick(CnsCtx *ctx, CnsTimer *timer) {
  (void) ctx;

  CnsRudpConnection *connection = cns_get_timer_user_data(timer);

  if (connection->received_heart_beat_pong) {
    connection->received_heart_beat_pong = false;

    PacketHeader new_header = {
      .kind = PacketKindHBPing,
    };
    connection->send_buffer.len = 0;
    encode_packet_header(&connection->send_buffer, &new_header);
    for (u32 i = 0; i < ROBUSTNESS_FACTOR; ++i)
      cns_udp_send(connection->dest, connection->send_buffer.items, connection->send_buffer.len);
  } else {
    connection_destroy(connection);
  }

  return CnsResultOk;
}

static CnsResult server_on_connected(CnsCtx *ctx, CnsConnection *_connection) {
  RudpCtx *rudp = cns_get_user_data(ctx);

  CnsRudpConnection *connection = malloc(sizeof(*connection));
  memset(connection, 0, sizeof(*connection));
  connection->connected_cb = rudp->connected_cb;
  connection->data_cb = rudp->data_cb;
  connection->disconnected_cb = rudp->disconnected_cb;
  connection->ctx = ctx;
  connection->dest = cns_udp_get_connection_dest(_connection);
  connection->internal = _connection;
  connection->heart_beat_timer =
    cns_start_timer(ctx, HEART_BEAT_TIMEOUT,
                    HEART_BEAT_TIMEOUT, on_heart_beat_tick);
  connection->received_pong = true;
  connection->received_heart_beat_pong = true;
  cns_set_timer_user_data(connection->heart_beat_timer, connection);
  DA_APPEND(rudp->connections, connection);

  cns_set_connection_user_data(_connection, connection);

  return CnsResultOk;
}

static CnsResult server_on_data(CnsCtx *ctx, CnsConnection *_connection, u8 *data, u64 data_len) {
  CnsRudpConnection *connection = cns_get_connection_user_data(_connection);

  if (!generic_on_data(ctx, connection, data, data_len)) {
    connection_destroy(connection);
    return CnsResultOk;
  }

  return CnsResultOk;
}

static CnsResult client_on_data(CnsCtx *ctx, const char *addr, u16 port, u8 *data, u64 data_len) {
  RudpCtx *rudp = cns_get_user_data(ctx);

  CnsRudpConnection *connection = NULL;

  for (u32 i = 0; i < rudp->connections.len; ++i) {
    if (strcmp(cns_udp_get_dest_address(rudp->connections.items[i]->dest), addr) == 0 &&
        cns_udp_get_dest_port(rudp->connections.items[i]->dest) == port) {
      connection = rudp->connections.items[i];
      break;
    }
  }

  if (!connection)
    return CnsResultNotOk;

  if (!generic_on_data(ctx, connection, data, data_len)) {
    connection_destroy(connection);
    return CnsResultOk;
  }

  return CnsResultOk;
}

static CnsResult on_retransmission_timeout(CnsCtx *ctx, CnsTimer *timer) {
  SentMessage *message = cns_get_timer_user_data(timer);

  cns_udp_send(message->connection->dest, message->data, message->len);

  if (++message->retransmissions_count < MAX_RETRANSMISSIONS_COUNT) {
    u64 timeout = INITIAL_RETRANSMISSION_TIMEOUT;
    for (u32 i = 0; i < message->retransmissions_count; ++i)
      timeout *= RETRANSMISSION_TIMEOUT_FACTOR;

    message->retransmission_timer =
      cns_start_timer(ctx, timeout, 0, on_retransmission_timeout);
    cns_set_timer_user_data(message->retransmission_timer, message);
  }

  return CnsResultOk;
}

CnsError cns_rudp_init(CnsCtx *ctx, u32 receive_timeout) {
  RudpCtx *rudp = malloc(sizeof(*rudp));
  memset(rudp, 0, sizeof(*rudp));

  cns_set_user_data(ctx, rudp);

  CnsUdpInitInfo _info = {
    .receive_timeout = receive_timeout,
    .data_cb = client_on_data,
  };

  return cns_udp_init(ctx, &_info);
}

void cns_rudp_destroy(CnsCtx *ctx) {
  RudpCtx *rudp = cns_get_user_data(ctx);

  for (u32 i = rudp->connections.len; i > 0; --i)
    connection_destroy(rudp->connections.items[i - 1]);
  if (rudp->connections.items)
    free(rudp->connections.items);
  free(rudp);
}

CnsError cns_rudp_listen(CnsCtx *ctx, u16 port, CnsRudpListenInfo *info) {
  RudpCtx *rudp = cns_get_user_data(ctx);
  rudp->connected_cb = info->connected_cb;
  rudp->data_cb = info->data_cb;
  rudp->disconnected_cb = info->disconnected_cb;

  CnsListenInfo _info = {
    .proto = CnsProtoUDP,
    .receive_timeout = info->receive_timeout,
    .connected_cb = server_on_connected,
    .data_cb = server_on_data,
    .disconnected_cb = NULL,
    .cert = {},
    .key = {},
    .do_not_reuse_address = info->do_not_reuse_address,
  };

  return cns_listen(ctx, port, &_info);
}

CnsRudpConnection *cns_rudp_connect(CnsCtx *ctx, const char *addr, u16 port, CnsRudpConnectInfo *info) {
  RudpCtx *rudp = cns_get_user_data(ctx);

  CnsUdpDest *dest = cns_udp_create_dest(ctx, addr, port);
  if (!dest)
    return NULL;

  CnsRudpConnection *connection = malloc(sizeof(*connection));
  memset(connection, 0, sizeof(*connection));
  connection->connected_cb = info->connected_cb;
  connection->data_cb = info->data_cb;
  connection->disconnected_cb = info->disconnected_cb;
  connection->ctx = ctx;
  connection->dest = dest;
  connection->heart_beat_timer =
    cns_start_timer(ctx, HEART_BEAT_TIMEOUT,
                    HEART_BEAT_TIMEOUT, on_heart_beat_tick);
  connection->received_ping = true;
  connection->owns_dest = true;
  connection->received_heart_beat_pong = true;
  cns_set_timer_user_data(connection->heart_beat_timer, connection);
  DA_APPEND(rudp->connections, connection);

  PacketHeader new_header = {
    .kind = PacketKindPing,
  };
  encode_packet_header(&connection->send_buffer, &new_header);
  for (u32 i = 0; i < ROBUSTNESS_FACTOR; ++i)
    cns_udp_send(connection->dest, connection->send_buffer.items, connection->send_buffer.len);

  return connection;
}

bool cns_rudp_send(CnsRudpConnection *connection, u8 *data, u64 data_len) {
  PacketHeader new_header = {
    .kind = PacketKindData,
    .as = {
      .data = {
        .index = ++connection->send_counter,
        .size = data_len,
      },
    },
  };
  connection->send_buffer.len = 0;
  encode_packet_header(&connection->send_buffer, &new_header);
  for (u32 i = 0; i < data_len; ++i)
    DA_APPEND(connection->send_buffer, data[i]);

  SentMessage *message = malloc(sizeof(*message));
  *message = (SentMessage) {
    .connection = connection,
    .index = new_header.as.data.index,
    .data = malloc(connection->send_buffer.len),
    .len = connection->send_buffer.len,
    .retransmission_timer =
      cns_start_timer(connection->ctx,
                      INITIAL_RETRANSMISSION_TIMEOUT,
                      0, on_retransmission_timeout),
    .retransmissions_count = 0,
  };
  cns_set_timer_user_data(message->retransmission_timer, message);
  memcpy(message->data,
         connection->send_buffer.items,
         connection->send_buffer.len);

  if (connection->sent_buffer_len < SENT_BUFFER_CAP) {
    connection->sent_buffer[connection->sent_buffer_len++] = message;
  } else {
    sent_message_destroy(connection->sent_buffer[0]);
    memmove(connection->sent_buffer,
            connection->sent_buffer + 1,
            (connection->sent_buffer_len - 1) * sizeof(*connection->sent_buffer));
    connection->sent_buffer[connection->sent_buffer_len - 1] = message;
  }

  return cns_udp_send(connection->dest, connection->send_buffer.items, connection->send_buffer.len);
}

void *cns_rudp_get_user_data(CnsCtx *ctx) {
  return ((RudpCtx *) cns_get_user_data(ctx))->user_data;
}

void cns_rudp_set_user_data(CnsCtx *ctx, void *user_data) {
  ((RudpCtx *) cns_get_user_data(ctx))->user_data = user_data;
}

void *cns_rudp_get_connection_user_data(CnsRudpConnection *connection) {
  return connection->user_data;
}

void cns_rudp_set_connection_user_data(CnsRudpConnection *connection, void *user_data) {
  connection->user_data = user_data;
}

char *cns_rudp_get_connection_address(CnsRudpConnection *connection) {
  return cns_udp_get_dest_address(connection->dest);
}

u16 cns_rudp_get_connection_port(CnsRudpConnection *connection) {
  return cns_udp_get_dest_port(connection->dest);
}
