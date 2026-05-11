#pragma once

#include "Protocol_Stack/OT_Instances/OT_types.h"
#include "my_logger.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <future>
#include <vector>

struct SocketHolder {
  int fd;           // socket
  int ret_fd;
};

/**
   Helper class to perform the UDP request/responses on simulated OpenThread
   nodes, inspired by OTNS simulator.
 */
class OT_Pipe_Helper {
public:
  OT_Pipe_Helper();
  ~OT_Pipe_Helper();
  bool node_send_simple(OT_TYPE ot_type, std::string payload);
  bool open_pipes(OT_TYPE type, int node_id);
  void close_pipes(OT_TYPE type);

  std::string extracted(std::thread &node_thread);
  std::future<std::vector<std::string>>
  node_async_reader(OT_TYPE ot_type, int timeout_micros,
                    std::string tmplate);
  static std::vector<std::string>
  node_async_worker(const SocketHolder sock_holder, int timeout_millis,
                    const std::string tmplate);

  // addresses
  SocketHolder dut_holder_;
  SocketHolder pg_holder_;

private:
};
