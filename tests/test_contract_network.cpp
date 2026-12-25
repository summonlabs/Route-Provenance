// Route Provenance - coordinator, client and program contracts over real loopback connections.
//
// Every wait is bounded; exceeding the bound is the failure. Everything binds 127.0.0.1 with an
// ephemeral port.
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "harness.hpp"
#include "route_provenance/runtime.hpp"
#include "support.hpp"

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#endif

using namespace rp_test;
using namespace route_provenance;

namespace {

constexpr unsigned kWaitMs = 15000;

[[nodiscard]] PublisherIdentity identity_of(std::uint64_t publisher, std::uint64_t boot,
                                            std::uint64_t epoch) {
  return PublisherIdentity{PublisherId::from_value(publisher), WorkerBootId::from_value(boot),
                           CoordinatorEpoch::from_value(epoch)};
}

/// One store with a coordinator in this process. The coordinator is publisher 1, boot 1, epoch 1.
struct Host {
  Fixture fixture;
  std::unique_ptr<ProvenanceServer> server;

  explicit Host(Limits limits = Limits::defaults(), AuthorityScope client_scope = AuthorityScope::fabric())
      : fixture(limits) {
    ServerOptions options;
    options.limits = limits;
    options.client_scope = client_scope;
    options.coordinator_authority = fixture.context();
    server = std::make_unique<ProvenanceServer>(fixture.store, options);
    std::string error;
    if (!server->start(error).is_ok()) {
      RP_FAIL("server did not start: " + error);
    }
  }

  [[nodiscard]] bool live(std::uint64_t publisher, std::uint64_t boot) const {
    return fixture.store.is_publisher_live(PublisherId::from_value(publisher),
                                           WorkerBootId::from_value(boot));
  }
  [[nodiscard]] bool wait_closed(std::uint64_t sessions) const {
    return wait_until(kWaitMs, [&]() { return server->stats().sessions_closed >= sessions; });
  }
};

[[nodiscard]] Result<HelloAckPayload> greet(ProvenanceClient& client, const PublisherIdentity& identity,
                                            AuthorityScope scope = AuthorityScope::fabric()) {
  RegistrationPayload registration;
  registration.role = 1;
  registration.identity = identity;
  registration.scope = scope;
  return client.hello(registration);
}

[[nodiscard]] std::unique_ptr<ProvenanceClient> open_client(std::uint16_t port,
                                                            Limits limits = Limits::defaults()) {
  auto client = std::make_unique<ProvenanceClient>(ClientOptions{"127.0.0.1", port, limits});
  std::string error;
  if (!client->connect(error).is_ok()) {
    RP_FAIL("client cannot connect: " + error);
  }
  return client;
}

[[nodiscard]] std::unique_ptr<ProvenanceClient> worker(std::uint16_t port, const PublisherIdentity& identity,
                                                       Limits limits = Limits::defaults()) {
  auto client = open_client(port, limits);
  const auto ack = greet(*client, identity);
  if (!ack.has_value() || !ack.value().accepted) {
    RP_FAIL("registration was refused: " + (ack.has_value() ? ack.value().detail : ack.detail()));
  }
  return client;
}

[[nodiscard]] PublicationPayload root_payload(std::uint64_t route, const std::string& key,
                                              const PublisherIdentity& identity, std::uint64_t attempt) {
  PublicationPayload payload;
  payload.key.route = RouteId::from_value(route);
  payload.key.semantic_key = key;
  payload.route_generation = RouteGeneration::from_value(1);
  payload.route_state_digest = Digest::hash("contract-network:" + std::to_string(route));
  payload.reason = ReasonCode::InitialRoute;
  payload.root_reason = RootReason::InitialPublication;
  payload.authority.publisher = identity;
  payload.authority.scope = AuthorityScope::fabric();
  payload.authority.attempt = MutationAttemptId::from_value(attempt);
  return payload;
}

[[nodiscard]] ByteVector frame_of(MessageId message, const PublisherIdentity& identity,
                                  const ByteVector& payload) {
  FrameHeader header;
  header.message = message;
  header.epoch = identity.epoch;
  header.publisher = identity.publisher;
  header.boot = identity.boot;
  ByteVector frame;
  if (!encode_frame(header, ByteSpan(payload.data(), payload.size()), Limits::defaults(), frame).is_ok()) {
    RP_FAIL("cannot encode a test frame");
  }
  return frame;
}

#if defined(_WIN32)
/// Plain TCP endpoint: a peer of the coordinator, or a coordinator the client talks to.
class RawSocket {
 public:
  RawSocket() {
    WSADATA data;
    static_cast<void>(WSAStartup(MAKEWORD(2, 2), &data));
  }
  explicit RawSocket(SOCKET socket) : socket_(socket) {}
  ~RawSocket() { close(); }
  RawSocket(const RawSocket&) = delete;
  RawSocket& operator=(const RawSocket&) = delete;

  [[nodiscard]] bool connect_to(std::uint16_t port, int receive_buffer = 0) {
    socket_ = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (receive_buffer != 0) {
      static_cast<void>(setsockopt(socket_, SOL_SOCKET, SO_RCVBUF,
                                   reinterpret_cast<const char*>(&receive_buffer), sizeof(receive_buffer)));
    }
    sockaddr_in address = loopback(port);
    return ::connect(socket_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0;
  }
  [[nodiscard]] std::uint16_t listen_any() {
    socket_ = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in address = loopback(0);
    int length = static_cast<int>(sizeof(address));
    if (::bind(socket_, reinterpret_cast<sockaddr*>(&address), length) != 0 || ::listen(socket_, 4) != 0 ||
        ::getsockname(socket_, reinterpret_cast<sockaddr*>(&address), &length) != 0) {
      return 0;
    }
    return ntohs(address.sin_port);
  }
  [[nodiscard]] SOCKET accept_one() { return ::accept(socket_, nullptr, nullptr); }
  [[nodiscard]] bool send_bytes(const ByteVector& bytes) {
    return ::send(socket_, reinterpret_cast<const char*>(bytes.data()), static_cast<int>(bytes.size()), 0) ==
           static_cast<int>(bytes.size());
  }
  /// True once at least the given number of bytes arrived; false at the end or after the bound.
  [[nodiscard]] bool receive(std::size_t bytes) {
    const DWORD bound = kWaitMs;
    static_cast<void>(setsockopt(socket_, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&bound),
                                 sizeof(bound)));
    char buffer[4096];
    std::size_t received = 0;
    while (received < bytes) {
      const int count = ::recv(socket_, buffer, static_cast<int>(sizeof(buffer)), 0);
      if (count <= 0) {
        return false;
      }
      received += static_cast<std::size_t>(count);
    }
    return true;
  }
  void close() {
    if (socket_ != INVALID_SOCKET) {
      static_cast<void>(::closesocket(socket_));
      socket_ = INVALID_SOCKET;
    }
  }

 private:
  [[nodiscard]] static sockaddr_in loopback(std::uint16_t port) {
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    return address;
  }
  SOCKET socket_ = INVALID_SOCKET;
};
#endif

// ---- programs ------------------------------------------------------------------

struct Program {
  std::string directory;
  std::string store;
  ChildProcess process;
  std::uint16_t port = 0;
  std::uint64_t epoch = 0;

  explicit Program(const std::string& label) {
    directory = make_temp_dir(label, scratch_dir());
    store = directory + "/store.rpstore";
  }
  ~Program() {
    process.terminate();
    remove_dir(directory);
  }
  Program(const Program&) = delete;
  Program& operator=(const Program&) = delete;

  [[nodiscard]] bool launch(const std::string& exe, const std::vector<std::string>& args,
                            const std::string& folder) {
    std::string error;
    auto launched = ChildProcess::launch(exe, args, directory + "/" + folder, error);
    if (!launched.has_value()) {
      RP_FAIL("cannot launch: " + error);
      return false;
    }
    process = std::move(*launched);
    return true;
  }

  /// Starts a coordinator and reads its announcement.
  [[nodiscard]] bool start(const std::string& folder, bool load) {
    std::vector<std::string> args{"--store", store};
    if (load) {
      args.push_back("--load");
    }
    if (!launch(coordinator_exe(), args, folder)) {
      return false;
    }
    if (!process.wait_for_output(" loaded=", kWaitMs)) {
      return false;
    }
    const std::string output = process.captured_output();
    port = static_cast<std::uint16_t>(std::stoul(output.substr(output.find("port=") + 5)));
    epoch = std::stoull(output.substr(output.find("epoch=") + 6));
    return true;
  }
};

struct ScriptRun {
  bool ended = false;
  unsigned long code = 0;
  std::string output;
};

[[nodiscard]] ScriptRun run_script(const Program& coordinator, const std::string& name, std::uint64_t boot,
                                   std::uint64_t epoch, const std::vector<std::string>& lines) {
  const std::string path = coordinator.directory + "/" + name + ".rpscript";
  {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    for (const std::string& line : lines) {
      file << line << "\n";
    }
  }
  ScriptRun run;
  std::string error;
  auto launched = ChildProcess::launch(
      publisher_exe(),
      {"--connect", "127.0.0.1:" + std::to_string(coordinator.port), "--publisher", "7", "--boot",
       std::to_string(boot), "--epoch", std::to_string(epoch), "--script", path},
      coordinator.directory + "/" + name, error);
  if (!launched.has_value()) {
    RP_FAIL("cannot launch the publisher: " + error);
    return run;
  }
  run.ended = launched->wait_for_exit_code(kWaitMs, run.code);
  run.output = launched->captured_output();
  return run;
}

[[nodiscard]] std::string file_bytes(const std::string& path) {
  std::ifstream file(path, std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
}

}  // namespace

// ---- frames and limits -----------------------------------------------------------

RP_TEST(contract_network, a_request_above_64_kib_is_served) {
  Limits limits;
  limits.max_semantic_key_bytes = 100000;
  Host host(limits);
  auto client = worker(host.server->port(), identity_of(7, 1, 1), limits);
  const auto published =
      client->publish(root_payload(70, std::string(70000, 'k'), identity_of(7, 1, 1), 1));
  RP_EXPECT_EQ(published.outcome(), Outcome::Created);
}

RP_TEST(contract_network, a_request_above_the_coordinator_bound_keeps_the_session) {
  Limits limits;
  limits.max_semantic_key_bytes = 10000;
  limits.max_frame_bytes = 4096;
  Host host(limits);
  Limits wide = limits;
  wide.max_frame_bytes = 256 * 1024;
  auto client = worker(host.server->port(), identity_of(7, 1, 1), wide);
  const auto published =
      client->publish(root_payload(71, std::string(8000, 'k'), identity_of(7, 1, 1), 1));
  RP_EXPECT_EQ(published.outcome(), Outcome::ResourceLimit);
  RP_EXPECT_TRUE(client->watermarks().has_value());
  RP_EXPECT_TRUE(host.live(7, 1));
}

RP_TEST(contract_network, an_answer_above_the_frame_bound_is_refused_with_its_reason) {
  Limits limits;
  limits.max_frame_bytes = 4096;
  Host host(limits);
  RP_REQUIRE_TRUE(host.fixture.publish_root(72, "big").has_value());
  for (std::uint64_t generation = 2; generation <= 40; ++generation) {
    RP_REQUIRE_TRUE(
        host.fixture.publish_successor(72, "big", generation, ReasonCode::RouteReplaced).has_value());
  }
  auto client = worker(host.server->port(), identity_of(7, 1, 1), limits);
  const auto snapshot = client->query_snapshot(derive_lineage_id(host.fixture.key(72, "big")));
  RP_EXPECT_EQ(snapshot.outcome(), Outcome::ResourceLimit);
  RP_EXPECT_TRUE(client->watermarks().has_value());
}

// ---- sessions ----------------------------------------------------------------------

#if defined(_WIN32)
RP_TEST(contract_network, every_session_inside_the_limit_is_served) {
  Host host;
  const std::uint32_t allowed = Limits::defaults().max_sessions;
  const ByteVector ping = frame_of(MessageId::Ping, identity_of(1, 1, 1), {});
  std::vector<std::unique_ptr<RawSocket>> peers;
  for (std::uint32_t i = 0; i < allowed; ++i) {
    peers.push_back(std::make_unique<RawSocket>());
    RP_REQUIRE_TRUE(peers.back()->connect_to(host.server->port()));
  }
  RP_REQUIRE_TRUE(wait_until(kWaitMs, [&]() { return host.server->stats().active_sessions == allowed; }));
  std::uint32_t answered = 0;
  for (const std::unique_ptr<RawSocket>& peer : peers) {
    if (peer->send_bytes(ping) && peer->receive(ping.size())) {
      ++answered;
    }
  }
  RP_EXPECT_EQ(answered, allowed);
}

RP_TEST(contract_network, a_peer_that_never_reads_holds_up_nobody) {
  Host host;
  RP_REQUIRE_TRUE(host.fixture.publish_root(73, "wide").has_value());
  for (std::uint64_t generation = 2; generation <= 400; ++generation) {
    RP_REQUIRE_TRUE(
        host.fixture.publish_successor(73, "wide", generation, ReasonCode::RouteReplaced).has_value());
  }
  auto healthy = worker(host.server->port(), identity_of(7, 1, 1));

  const PublisherIdentity silent = identity_of(8, 1, 1);
  RawSocket peer;
  RP_REQUIRE_TRUE(peer.connect_to(host.server->port(), 2048));
  RegistrationPayload registration;
  registration.identity = silent;
  registration.scope = AuthorityScope::fabric();
  ByteVector payload;
  RP_REQUIRE_TRUE(encode_registration(registration, payload, Limits::defaults()).is_ok());
  RP_REQUIRE_TRUE(peer.send_bytes(frame_of(MessageId::Hello, silent, payload)));
  QueryPayload query;
  query.lineage = derive_lineage_id(host.fixture.key(73, "wide"));
  RP_REQUIRE_TRUE(encode_query(query, payload, Limits::defaults()).is_ok());
  const ByteVector request = frame_of(MessageId::SnapshotRequest, silent, payload);
  for (int i = 0; i < 200; ++i) {
    RP_REQUIRE_TRUE(peer.send_bytes(request));
  }
  RP_REQUIRE_TRUE(wait_until(kWaitMs, [&]() { return host.live(8, 1); }));
  // Long enough for the unread answers to fill the connection, whatever its buffers hold.
  const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(2);
  std::uint32_t failed = 0;
  while (failed == 0 && std::chrono::steady_clock::now() < end) {
    failed += healthy->watermarks().has_value() ? 0U : 1U;
  }
  RP_EXPECT_EQ(failed, 0U);
  RP_EXPECT_TRUE(host.live(7, 1));
  // Stopping does not wait for the silent peer either.
  std::atomic<bool> stopped{false};
  std::thread stopper([&]() {
    static_cast<void>(host.server->stop());
    stopped.store(true);
  });
  RP_EXPECT_TRUE(wait_until(kWaitMs, [&]() { return stopped.load(); }));
  peer.close();
  stopper.join();
}

RP_TEST(contract_network, a_failed_exchange_ends_the_connection) {
  // A coordinator whose first answer is damaged and is followed by another one.
  RawSocket listener;
  const std::uint16_t port = listener.listen_any();
  RP_REQUIRE_TRUE(port != 0);
  DependencyWatermarks marks;
  marks.epoch = CoordinatorEpoch::from_value(99);
  ResponsePayload response;
  encode_watermarks_body(marks, response.body);
  ByteVector payload;
  RP_REQUIRE_TRUE(encode_response(response, payload, Limits::defaults()).is_ok());
  const ByteVector good = frame_of(MessageId::Result, PublisherIdentity{}, payload);
  ByteVector damaged = good;
  damaged.back() ^= std::byte{0xFF};
  damaged.insert(damaged.end(), good.begin(), good.end());

  auto client = open_client(port);
  RawSocket coordinator(listener.accept_one());
  std::thread answer([&]() {
    if (coordinator.receive(1)) {
      static_cast<void>(coordinator.send_bytes(damaged));
    }
  });
  RP_EXPECT_EQ(client->watermarks().outcome(), Outcome::WireIntegrityFailure);
  answer.join();
  RP_EXPECT_FALSE(client->connected());
  // The second answer belongs to no request and must never be returned.
  RP_EXPECT_FALSE(client->watermarks().has_value());
}
#endif

RP_TEST(contract_network, a_session_that_ended_frees_its_place) {
  Limits limits;
  limits.max_sessions = 2;
  limits.max_publishers = 1000;
  Host host(limits);
  RP_REQUIRE_TRUE(host.fixture.publish_root(79, "busy").has_value());
  for (std::uint64_t generation = 2; generation <= 200; ++generation) {
    RP_REQUIRE_TRUE(
        host.fixture.publish_successor(79, "busy", generation, ReasonCode::RouteReplaced).has_value());
  }
  // One session keeps the coordinator busy, so that the end of a session and the arrival of the
  // next peer are often noticed together.
  auto busy = worker(host.server->port(), identity_of(8, 1, 1), limits);
  const RouteLineageId lineage = derive_lineage_id(host.fixture.key(79, "busy"));
  std::atomic<bool> done{false};
  std::atomic<std::uint32_t> answers{0};
  std::atomic<std::uint32_t> failures{0};
  std::thread load([&]() {
    while (!done.load() && failures.load() == 0) {
      if (busy->query_snapshot(lineage).has_value()) {
        answers.fetch_add(1);
      } else {
        failures.fetch_add(1);
      }
    }
  });
  static_cast<void>(wait_until(kWaitMs, [&]() { return answers.load() + failures.load() != 0; }));
  std::uint32_t refused = 0;
  for (std::uint64_t boot = 1; boot <= 400; ++boot) {
    auto client = open_client(host.server->port());
    const auto ack = greet(*client, identity_of(7, boot, 1));
    refused += ack.has_value() && ack.value().accepted ? 0U : 1U;
    client->close();
  }
  done.store(true);
  load.join();
  RP_EXPECT_EQ(refused, 0U);
  RP_EXPECT_EQ(failures.load(), 0U);
}

RP_TEST(contract_network, a_connection_above_the_limit_hears_the_reason) {
  Limits limits;
  limits.max_sessions = 1;
  Host host(limits);
  auto admitted = worker(host.server->port(), identity_of(7, 1, 1));
  auto extra = open_client(host.server->port());
  const auto refused = greet(*extra, identity_of(8, 1, 1));
  RP_EXPECT_EQ(refused.outcome(), Outcome::SessionRejected);
  RP_EXPECT_TRUE(admitted->watermarks().has_value());
}

// ---- identity and authority ------------------------------------------------------------

RP_TEST(contract_network, an_epoch_advance_leaves_the_coordinator_in_charge) {
  Host host;
  RP_EXPECT_EQ(host.server->advance_epoch(CoordinatorEpoch::from_value(2)).outcome(), Outcome::Updated);
  RP_EXPECT_EQ(host.server->advance_epoch(CoordinatorEpoch::from_value(3)).outcome(), Outcome::Updated);
  auto client = worker(host.server->port(), identity_of(7, 1, 3));
  RP_EXPECT_TRUE(host.live(7, 1));
  client->close();
  RP_EXPECT_TRUE(host.wait_closed(1));
  RP_EXPECT_FALSE(host.live(7, 1));
}

RP_TEST(contract_network, every_boot_of_a_connection_ends_with_it) {
  Host host;
  auto client = worker(host.server->port(), identity_of(7, 1, 1));
  const auto second = greet(*client, identity_of(8, 1, 1));
  RP_REQUIRE_HAS_VALUE(second);
  RP_EXPECT_TRUE(second.value().accepted);
  client->close();
  RP_EXPECT_TRUE(host.wait_closed(1));
  RP_EXPECT_FALSE(host.live(7, 1));
  RP_EXPECT_FALSE(host.live(8, 1));
}

RP_TEST(contract_network, a_second_connection_cannot_take_a_registered_boot) {
  Host host;
  auto owner = worker(host.server->port(), identity_of(7, 1, 1));
  auto other = open_client(host.server->port());
  const auto ack = greet(*other, identity_of(7, 1, 1));
  RP_REQUIRE_HAS_VALUE(ack);
  RP_EXPECT_FALSE(ack.value().accepted);
  other->close();
  RP_EXPECT_TRUE(host.wait_closed(1));
  RP_EXPECT_TRUE(host.live(7, 1));
  RP_EXPECT_EQ(owner->publish(root_payload(74, "owner", identity_of(7, 1, 1), 1)).outcome(),
               Outcome::Created);
}

RP_TEST(contract_network, a_worker_cannot_take_the_identity_of_the_coordinator) {
  Host host;
  auto thief = open_client(host.server->port());
  const auto ack = greet(*thief, identity_of(1, 2, 1));
  RP_REQUIRE_HAS_VALUE(ack);
  RP_EXPECT_FALSE(ack.value().accepted);
  thief->close();

  auto client = worker(host.server->port(), identity_of(7, 1, 1));
  FencePayload fence;
  fence.publisher = PublisherId::from_value(1);
  fence.boot = WorkerBootId::from_value(1);
  fence.authority = root_payload(1, "f", identity_of(7, 1, 1), 1).authority;
  RP_EXPECT_EQ(client->fence(fence).outcome(), Outcome::Unauthorized);
  RP_EXPECT_TRUE(host.live(1, 1));
  client->close();
  RP_EXPECT_TRUE(wait_until(kWaitMs, [&]() { return host.server->stats().active_sessions == 0; }));
  RP_EXPECT_FALSE(host.live(7, 1));
}

RP_TEST(contract_network, a_session_cannot_fence_in_the_name_of_the_coordinator) {
  Host host;
  auto victim = worker(host.server->port(), identity_of(7, 1, 1));
  auto client = open_client(host.server->port());
  const auto ack = greet(*client, identity_of(8, 1, 1), AuthorityScope::route(RouteId::from_value(5)));
  RP_REQUIRE_HAS_VALUE(ack);
  RP_REQUIRE_TRUE(ack.value().accepted);
  FencePayload fence;
  fence.publisher = PublisherId::from_value(7);
  fence.boot = WorkerBootId::from_value(1);
  fence.authority = root_payload(1, "f", identity_of(1, 1, 1), 1).authority;
  RP_EXPECT_EQ(client->fence(fence).outcome(), Outcome::Unauthorized);
  // In its own name the session has no fabric scope.
  fence.authority.publisher = identity_of(8, 1, 1);
  RP_EXPECT_EQ(client->fence(fence).outcome(), Outcome::Unauthorized);
  RP_EXPECT_TRUE(host.live(7, 1));
}

RP_TEST(contract_network, a_session_keeps_to_the_scope_it_was_granted) {
  Host host(Limits::defaults(), AuthorityScope::route(RouteId::from_value(75)));
  auto client = worker(host.server->port(), identity_of(7, 1, 1));
  RP_EXPECT_EQ(client->publish(root_payload(76, "outside", identity_of(7, 1, 1), 1)).outcome(),
               Outcome::Unauthorized);
  RP_EXPECT_EQ(client->publish(root_payload(75, "inside", identity_of(7, 1, 1), 2)).outcome(),
               Outcome::Created);
}

RP_TEST(contract_network, a_registration_without_a_scope_is_refused) {
  Host host;
  auto client = open_client(host.server->port());
  const auto ack = greet(*client, identity_of(7, 1, 1), AuthorityScope::none());
  RP_REQUIRE_HAS_VALUE(ack);
  RP_EXPECT_FALSE(ack.value().accepted);
}

RP_TEST(contract_network, a_request_written_for_another_epoch_or_worker_is_refused) {
  Host host;
  auto client = worker(host.server->port(), identity_of(7, 1, 1));
  const PublicationPayload waiting = root_payload(77, "late", identity_of(7, 1, 1), 1);
  RP_EXPECT_EQ(host.server->advance_epoch(CoordinatorEpoch::from_value(2)).outcome(), Outcome::Updated);
  const auto again = greet(*client, identity_of(7, 1, 2));
  RP_REQUIRE_HAS_VALUE(again);
  RP_REQUIRE_TRUE(again.value().accepted);
  RP_EXPECT_EQ(client->publish(waiting).outcome(), Outcome::StaleEpoch);
  RP_EXPECT_EQ(client->publish(root_payload(77, "late", identity_of(9, 1, 2), 2)).outcome(),
               Outcome::Unauthorized);
  RP_EXPECT_EQ(client->publish(root_payload(77, "late", identity_of(7, 1, 2), 3)).outcome(),
               Outcome::Created);
}

// ---- programs --------------------------------------------------------------------------

RP_TEST(contract_network, coordinator_refuses_values_it_cannot_use) {
  const std::vector<std::vector<std::string>> wrong{
      {"--max-sessions", "4294967297"}, {"--epoch", "18446744073709551617"}, {"--ready-file"}};
  for (std::size_t i = 0; i < wrong.size(); ++i) {
    Program program("wrong-option-" + std::to_string(i));
    std::vector<std::string> args{"--store", program.store};
    args.insert(args.end(), wrong[i].begin(), wrong[i].end());
    RP_REQUIRE_TRUE(program.launch(coordinator_exe(), args, "c"));
    unsigned long code = 0;
    RP_EXPECT_TRUE(program.process.wait_for_exit_code(5000, code));
    RP_EXPECT_EQ(code, 2UL);
  }
}

RP_TEST(contract_network, coordinator_epoch_is_saved_before_it_is_announced) {
  Program program("epoch");
  RP_REQUIRE_TRUE(program.start("first", false));
  std::uint64_t previous = program.epoch;
  for (int restart = 0; restart < 2; ++restart) {
    program.process.terminate();
    RP_REQUIRE_TRUE(program.start("restart-" + std::to_string(restart), true));
    RP_EXPECT_GT(program.epoch, previous);
    previous = program.epoch;
  }
  RP_REQUIRE_TRUE(program.process.write_stdin("epoch 40\n"));
  RP_REQUIRE_TRUE(program.process.wait_for_output("EPOCH outcome=UPDATED", kWaitMs));
  program.process.terminate();
  RP_REQUIRE_TRUE(program.start("after-advance", true));
  RP_EXPECT_GT(program.epoch, 40ULL);
}

RP_TEST(contract_network, coordinator_does_not_replace_an_existing_store) {
  Program program("existing");
  RP_REQUIRE_TRUE(program.start("first", false));
  const ScriptRun run = run_script(program, "publish", 11, program.epoch,
                                   {"lineage 78 kept", "register",
                                    "publish gen=1 reason=INITIAL_ROUTE root=INITIAL_PUBLICATION"});
  RP_EXPECT_TRUE(run.output.find("outcome=CREATED") != std::string::npos);
  RP_REQUIRE_TRUE(program.process.write_stdin("quit\n"));
  unsigned long code = 1;
  RP_REQUIRE_TRUE(program.process.wait_for_exit_code(kWaitMs, code));
  RP_EXPECT_EQ(code, 0UL);
  const std::string before = file_bytes(program.store);
  RP_REQUIRE_TRUE(!before.empty());

  RP_REQUIRE_TRUE(program.launch(coordinator_exe(), {"--store", program.store}, "second"));
  static_cast<void>(program.process.write_stdin("quit\n"));
  RP_REQUIRE_TRUE(program.process.wait_for_exit_code(kWaitMs, code));
  RP_EXPECT_NE(code, 0UL);
  RP_EXPECT_TRUE(file_bytes(program.store) == before);
}

RP_TEST(contract_network, coordinator_reports_a_file_it_could_not_write) {
  Program program("unwritable");
  RP_REQUIRE_TRUE(program.launch(coordinator_exe(),
                                 {"--store", program.store, "--ready-file",
                                  program.directory + "/no-such-folder/ready.txt"},
                                 "ready"));
  unsigned long code = 0;
  RP_EXPECT_TRUE(program.process.wait_for_exit_code(5000, code));
  RP_EXPECT_NE(code, 0UL);

  Program lost("lost-folder");
  lost.store = lost.directory + "/no-such-folder/store.rpstore";
  RP_REQUIRE_TRUE(lost.launch(coordinator_exe(), {"--store", lost.store}, "store"));
  static_cast<void>(lost.process.write_stdin("quit\n"));
  code = 0;
  RP_EXPECT_TRUE(lost.process.wait_for_exit_code(kWaitMs, code));
  RP_EXPECT_NE(code, 0UL);
}

RP_TEST(contract_network, publisher_refuses_what_it_does_not_understand) {
  Program program("script");
  RP_REQUIRE_TRUE(program.start("coordinator", false));
  const std::vector<std::string> wrong{
      "publish gen=1 reason=INITAL_ROUTE root=INITIAL_PUBLICATION",
      "publish gen=1 reason=INITIAL_ROUTE root=INITIAL_PUBLICATION path=4",
      "publish gen=1 reason=INITIAL_ROUTE root=INITIAL_PUBLICATION polcy=4"};
  std::uint64_t boot = 20;
  for (const std::string& line : wrong) {
    ++boot;
    const ScriptRun run =
        run_script(program, "wrong-" + std::to_string(boot), boot, program.epoch,
                   {"lineage " + std::to_string(boot) + " wrong", "register", line});
    RP_EXPECT_TRUE(run.ended);
    RP_EXPECT_TRUE(run.output.find("outcome=CREATED") == std::string::npos);
    RP_EXPECT_NE(run.code, 0UL);
  }
  // A refused registration is no success either; a script that did everything is.
  const ScriptRun stale = run_script(program, "stale", 30, program.epoch + 5, {"register"});
  RP_EXPECT_TRUE(stale.output.find("accepted=false") != std::string::npos);
  RP_EXPECT_NE(stale.code, 0UL);
  const ScriptRun good = run_script(program, "good", 31, program.epoch,
                                    {"lineage 31 good", "register",
                                     "publish gen=1 reason=INITIAL_ROUTE root=INITIAL_PUBLICATION"});
  RP_EXPECT_TRUE(good.output.find("outcome=CREATED") != std::string::npos);
  RP_EXPECT_EQ(good.code, 0UL);
}

RP_TEST(contract_network, publisher_can_name_every_record) {
  Program program("names");
  RP_REQUIRE_TRUE(program.start("coordinator", false));
  // Record identities use all 64 bits, so about half of them have 20 digits.
  auto client = worker(program.port, identity_of(8, 1, program.epoch));
  std::uint64_t route = 100;
  ProvenanceNodeId record;
  while (record.value() < 10000000000000000000ULL && route < 200) {
    ++route;
    const auto published =
        client->publish(root_payload(route, "named", identity_of(8, 1, program.epoch), route));
    RP_REQUIRE_HAS_VALUE(published);
    record = published.value().node;
  }
  const ScriptRun run = run_script(program, "edge", 41, program.epoch,
                                   {"lineage " + std::to_string(route) + " named", "register",
                                    "publish gen=2 reason=ROUTE_REPLACED edge=REPLACES:" + record.to_string()});
  RP_EXPECT_TRUE(run.output.find("outcome=CREATED") != std::string::npos);
  const auto snapshot =
      client->query_snapshot(derive_lineage_id(LineageKey{RouteId::from_value(route), "named"}));
  RP_REQUIRE_HAS_VALUE(snapshot);
  RP_REQUIRE_EQ(snapshot.value().edges.size(), 1U);
  RP_EXPECT_EQ(snapshot.value().edges[0].type, EdgeType::Replaces);
}
