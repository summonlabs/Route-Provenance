// Route Provenance - contract cases: values, the ancestry graph and the inspection tool.
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

#include "harness.hpp"
#include "route_provenance/graph.hpp"
#include "route_provenance/runtime.hpp"
#include "support.hpp"

using namespace rp_test;
using namespace route_provenance;

namespace {

[[nodiscard]] AuthorityContext graph_authority(std::uint64_t attempt) {
  AuthorityContext authority;
  authority.scope = AuthorityScope::fabric();
  authority.attempt = MutationAttemptId::from_value(attempt);
  authority.publisher = PublisherIdentity{PublisherId::from_value(1), WorkerBootId::from_value(1),
                                          CoordinatorEpoch::from_value(1)};
  return authority;
}

[[nodiscard]] ProvenanceNode graph_node(std::uint64_t lineage, std::uint64_t generation) {
  ProvenanceNode node;
  node.lineage = RouteLineageId::from_value(lineage);
  node.kind = NodeKind::RouteGeneration;
  node.route = RouteId::from_value(lineage);
  node.route_generation = RouteGeneration::from_value(generation);
  node.route_state_digest = Digest::hash("state" + std::to_string(generation));
  node.lifecycle = NodeLifecycle::Current;
  node.authority = graph_authority(generation);
  finalize_node(node);
  return node;
}

/// Edge from the record of a newer generation to the record it derives from.
[[nodiscard]] ProvenanceEdge graph_edge(const ProvenanceNode& from, const ProvenanceNode& to) {
  ProvenanceEdge edge;
  edge.lineage = from.lineage;
  edge.type = EdgeType::DerivedFrom;
  edge.from = from.id;
  edge.to = to.id;
  edge.predecessor_route_generation = to.route_generation;
  edge.successor_route_generation = from.route_generation;
  edge.authority = graph_authority(1000 + from.route_generation.value());
  finalize_edge(edge);
  return edge;
}

/// A chain of records, newest last.
[[nodiscard]] std::vector<ProvenanceNode> build_chain(ProvenanceGraph& graph, std::uint64_t length) {
  const Limits limits = Limits::defaults();
  std::vector<ProvenanceNode> nodes;
  for (std::uint64_t generation = 1; generation <= length; ++generation) {
    nodes.push_back(graph_node(1, generation));
    RP_REQUIRE_TRUE(graph.add_node(nodes.back(), limits).is_ok());
    if (generation > 1) {
      RP_REQUIRE_TRUE(graph.add_edge(graph_edge(nodes.back(), nodes[nodes.size() - 2]), limits).is_ok());
    }
  }
  return nodes;
}

}  // namespace

RP_TEST(contract_lineage, undefined_enumeration_values_are_refused) {
  Fixture fixture;
  PublishRouteRequest request = fixture.route_request(1, "route/a", 1, static_cast<ReasonCode>(77));
  request.root_reason = RootReason::InitialPublication;
  RP_EXPECT_EQ(fixture.store.publish_route(request).outcome(), Outcome::MalformedRequest);

  request = fixture.route_request(2, "route/b", 1, ReasonCode::InitialRoute);
  request.root_reason = RootReason::InitialPublication;
  request.source = static_cast<SourceClass>(0);
  RP_EXPECT_EQ(fixture.store.publish_route(request).outcome(), Outcome::MalformedRequest);

  request = fixture.route_request(3, "route/c", 1, ReasonCode::InitialRoute);
  request.root_reason = static_cast<RootReason>(9);
  RP_EXPECT_EQ(fixture.store.publish_route(request).outcome(), Outcome::MalformedRequest);

  RP_REQUIRE_HAS_VALUE(fixture.publish_root(4, "route/d"));
  request = fixture.route_request(4, "route/d", 2, ReasonCode::RouteReplaced);
  EdgeSpec edge;
  edge.type = static_cast<EdgeType>(99);
  edge.target = fixture.current_node(4, "route/d").value().id;
  request.edges.push_back(edge);
  RP_EXPECT_EQ(fixture.store.publish_route(request).outcome(), Outcome::MalformedRequest);

  RP_EXPECT_EQ(EvidenceVector::create({{static_cast<EvidenceField>(40), 5}}, Limits::defaults()).outcome(),
               Outcome::MalformedRequest);
}

RP_TEST(contract_lineage, convergence_binding_requires_a_step) {
  Bindings bindings;
  ConvergenceBinding convergence;
  convergence.plan = ConvergencePlanId::from_value(4);
  convergence.generation = ConvergencePlanGeneration::from_value(1);
  bindings.convergence = convergence;
  RP_EXPECT_EQ(validate_bindings(ReasonCode::ConvergenceComplete, bindings).outcome(),
               Outcome::MalformedRequest);
  bindings.convergence->step = ConvergenceStepId::from_value(1);
  RP_EXPECT_TRUE(validate_bindings(ReasonCode::ConvergenceComplete, bindings).is_ok());
}

RP_TEST(contract_lineage, an_identity_has_one_spelling) {
  RP_EXPECT_FALSE(RouteId::parse("007").has_value());
  RP_EXPECT_FALSE(RouteId::parse("00000000000000000001").has_value());
  const auto parsed = RouteId::parse("18446744073709551615");
  RP_REQUIRE_TRUE(parsed.has_value());
  RP_EXPECT_STREQ(parsed->to_string(), "18446744073709551615");
}

RP_TEST(contract_lineage, parent_and_child_limits_bound_their_own_side) {
  // Parents are the direct causes of a record, children its direct effects.
  Limits limits = Limits::defaults();
  limits.max_parents_per_node = 1;
  limits.max_children_per_node = 2;
  ProvenanceGraph graph;
  std::vector<ProvenanceNode> nodes;
  for (std::uint64_t generation = 1; generation <= 4; ++generation) {
    nodes.push_back(graph_node(1, generation));
    RP_REQUIRE_TRUE(graph.add_node(nodes.back(), limits).is_ok());
  }
  // Two effects of one record are within the bound of two children.
  RP_EXPECT_TRUE(graph.add_edge(graph_edge(nodes[1], nodes[0]), limits).is_ok());
  RP_EXPECT_TRUE(graph.add_edge(graph_edge(nodes[2], nodes[0]), limits).is_ok());
  // A third child breaks it, and the check without a mutation says so too.
  RP_EXPECT_EQ(graph.check_add_edge(nodes[3].id, nodes[0].id, limits).outcome(), Outcome::ResourceLimit);
  RP_EXPECT_EQ(graph.add_edge(graph_edge(nodes[3], nodes[0]), limits).outcome(), Outcome::ResourceLimit);
  // A second cause breaks the bound of one parent.
  RP_EXPECT_TRUE(graph.add_edge(graph_edge(nodes[3], nodes[1]), limits).is_ok());
  RP_EXPECT_EQ(graph.add_edge(graph_edge(nodes[3], nodes[2]), limits).outcome(), Outcome::ResourceLimit);
}

RP_TEST(contract_lineage, the_graph_refuses_edges_its_own_check_rejects) {
  const Limits limits = Limits::defaults();
  ProvenanceGraph graph;
  const ProvenanceNode own = graph_node(1, 2);
  const ProvenanceNode cause = graph_node(1, 1);
  const ProvenanceNode foreign = graph_node(2, 1);
  RP_REQUIRE_TRUE(graph.add_node(own, limits).is_ok());
  RP_REQUIRE_TRUE(graph.add_node(cause, limits).is_ok());
  RP_REQUIRE_TRUE(graph.add_node(foreign, limits).is_ok());
  RP_EXPECT_EQ(graph.add_edge(graph_edge(own, foreign), limits).outcome(), Outcome::InvalidDerivation);
  ProvenanceEdge nameless = graph_edge(own, cause);
  nameless.id = ProvenanceEdgeId{};
  RP_EXPECT_EQ(graph.add_edge(nameless, limits).outcome(), Outcome::MalformedRequest);
  const ProvenanceEdge edge = graph_edge(own, cause);
  RP_EXPECT_TRUE(graph.add_edge(edge, limits).is_ok());
  ProvenanceEdge second = edge;
  second.id = ProvenanceEdgeId::from_value(edge.id.value() ^ 1U);
  RP_EXPECT_EQ(graph.add_edge(second, limits).outcome(), Outcome::Conflict);
  RP_EXPECT_TRUE(graph.validate_structure().is_ok());
}

RP_TEST(contract_lineage, a_cut_traversal_is_marked) {
  ProvenanceGraph graph;
  const std::vector<ProvenanceNode> nodes = build_chain(graph, 8);
  Limits limits = Limits::defaults();
  limits.max_traversal_depth = 3;
  TraversalResult result;
  // The configured depth is a bound like the others: reaching it is reported.
  RP_EXPECT_EQ(graph.traverse(nodes.back().id, TraversalDirection::Outgoing, TraversalBounds{}, limits,
                              result).outcome(),
               Outcome::ResourceLimit);
  RP_EXPECT_TRUE(result.truncated);
  RP_EXPECT_EQ(result.nodes.size(), 4U);
  // A depth the caller chose is no failure, but the answer says that it was cut.
  TraversalBounds shallow;
  shallow.max_depth = 2;
  RP_EXPECT_TRUE(graph.traverse(nodes.back().id, TraversalDirection::Outgoing, shallow, limits, result).is_ok());
  RP_EXPECT_TRUE(result.truncated);
  RP_EXPECT_EQ(result.nodes.size(), 3U);
  // A depth that reaches the last record cuts nothing.
  shallow.max_depth = 2;
  RP_EXPECT_TRUE(graph.traverse(nodes[2].id, TraversalDirection::Outgoing, shallow, limits, result).is_ok());
  RP_EXPECT_FALSE(result.truncated);
  // A breached result bound keeps what was reached.
  TraversalBounds narrow;
  narrow.max_results = 2;
  RP_EXPECT_EQ(graph.traverse(nodes.back().id, TraversalDirection::Outgoing, narrow, limits, result).outcome(),
               Outcome::ResourceLimit);
  RP_EXPECT_EQ(result.nodes.size(), 2U);
  RP_EXPECT_EQ(result.edges.size(), 1U);
}

RP_TEST(contract_lineage, a_bounded_explanation_keeps_its_steps_and_its_mark) {
  Fixture fixture;
  RP_REQUIRE_HAS_VALUE(fixture.publish_root(1, "route/a"));
  for (std::uint64_t generation = 2; generation <= 6; ++generation) {
    RP_REQUIRE_HAS_VALUE(fixture.publish_successor(1, "route/a", generation, ReasonCode::RouteReplaced));
  }
  const ProvenanceNodeId subject = fixture.current_node(1, "route/a").value().id;
  const auto by_nodes = fixture.store.explain(ExplainRequest{subject, ExplainMode::FullAncestry, 0, 3});
  RP_REQUIRE_HAS_VALUE(by_nodes);
  RP_EXPECT_TRUE(by_nodes.value().truncated);
  RP_EXPECT_EQ(by_nodes.value().steps.size(), 3U);
  const auto by_depth = fixture.store.explain(ExplainRequest{subject, ExplainMode::FullAncestry, 2, 0});
  RP_REQUIRE_HAS_VALUE(by_depth);
  RP_EXPECT_TRUE(by_depth.value().truncated);
  RP_EXPECT_EQ(by_depth.value().steps.size(), 2U);
  // The immediate cause is one step by definition, not a cut ancestry.
  const auto immediate = fixture.store.explain(ExplainRequest{subject, ExplainMode::ImmediateCause, 0, 0});
  RP_REQUIRE_HAS_VALUE(immediate);
  RP_EXPECT_FALSE(immediate.value().truncated);
  RP_EXPECT_EQ(immediate.value().steps.size(), 1U);
}

#if defined(RP_RPCTL_EXE) && defined(RP_COORDINATOR_EXE)
namespace {

constexpr unsigned kToolBudgetMs = 60000;

struct ToolRun {
  unsigned long code = 0;
  std::string output;
};

/// Runs rpctl to its end and returns its exit code and output.
[[nodiscard]] ToolRun run_tool(const std::string& directory, const std::vector<std::string>& args) {
  std::string error;
  auto launched = ChildProcess::launch(RP_RPCTL_EXE, args, directory, error);
  if (!launched.has_value()) {
    RP_FAIL("cannot launch rpctl: " + error);
    throw TestAborted{};
  }
  ToolRun run;
  RP_REQUIRE_TRUE(launched->wait_for_exit_code(kToolBudgetMs, run.code));
  run.output = launched->captured_output();
  return run;
}

[[nodiscard]] bool contains(const std::string& text, const std::string& part) {
  return text.find(part) != std::string::npos;
}

constexpr std::uint64_t kTwentyDigits = 10'000'000'000'000'000'000ULL;

/// A store file with a lineage of three generations. Its lineage identity needs all twenty
/// digits, its current record does not, so that one case covers one defect.
struct StoreFile {
  std::string directory = make_temp_dir("tool", scratch_dir());
  std::string path = directory + "/store.rpstore";
  Fixture fixture;
  std::string name;
  RouteLineageId lineage;
  ProvenanceNodeId current;

  StoreFile() {
    for (std::uint64_t route = 1;; ++route) {
      name = "route/" + std::to_string(route);
      lineage = derive_lineage_id(fixture.key(route, name));
      if (lineage.value() < kTwentyDigits) {
        continue;
      }
      RP_REQUIRE_HAS_VALUE(fixture.publish_root(route, name));
      RP_REQUIRE_HAS_VALUE(fixture.publish_successor(route, name, 2, ReasonCode::RouteReplaced));
      RP_REQUIRE_HAS_VALUE(fixture.publish_successor(route, name, 3, ReasonCode::RouteReplaced));
      current = fixture.current_node(route, name).value().id;
      if (current.value() < kTwentyDigits) {
        break;
      }
    }
    RP_REQUIRE_TRUE(fixture.store.save(path).is_ok());
  }
  ~StoreFile() { remove_dir(directory); }
  StoreFile(const StoreFile&) = delete;
  StoreFile& operator=(const StoreFile&) = delete;
};

/// A coordinator process with one lineage of two generations, published by its own session.
struct ToolCoordinator {
  std::string directory = make_temp_dir("tool-online", scratch_dir());
  std::string address;
  LineageKey key{RouteId::from_value(7), "route/online"};
  RouteLineageId lineage = derive_lineage_id(key);
  ProvenanceNodeId root;
  ProvenanceNodeId current;
  std::optional<ChildProcess> process;

  ToolCoordinator() {
    std::string error;
    process = ChildProcess::launch(
        RP_COORDINATOR_EXE, {"--store", directory + "/store.rpstore", "--epoch", "3"}, directory, error);
    RP_REQUIRE_TRUE(process.has_value());
    RP_REQUIRE_TRUE(process->wait_for_output("loaded=", kToolBudgetMs));
    const std::string banner = process->captured_output();
    const std::size_t start = banner.find("port=") + 5;
    const std::string port = banner.substr(start, banner.find(' ', start) - start);
    address = "127.0.0.1:" + port;

    ClientOptions options;
    options.port = static_cast<std::uint16_t>(std::stoul(port));
    ProvenanceClient client(options);
    RP_REQUIRE_TRUE(client.connect(error).is_ok());
    RegistrationPayload registration;
    registration.role = 1;
    registration.identity = PublisherIdentity{PublisherId::from_value(500), WorkerBootId::from_value(1),
                                              CoordinatorEpoch::from_value(3)};
    registration.scope = AuthorityScope::fabric();
    const auto ack = client.hello(registration);
    RP_REQUIRE_HAS_VALUE(ack);
    RP_REQUIRE_TRUE(ack.value().accepted);
    std::uint64_t attempt = 0;
    while (root.value() == 0 || root.value() >= kTwentyDigits || current.value() >= kTwentyDigits) {
      key.route = RouteId::from_value(key.route.value() + 1);
      lineage = derive_lineage_id(key);
      PublicationPayload payload;
      payload.key = key;
      payload.route_generation = RouteGeneration::from_value(1);
      payload.route_state_digest = Digest::hash("online:1");
      payload.root_reason = RootReason::InitialPublication;
      payload.authority.publisher = registration.identity;
      payload.authority.scope = registration.scope;
      payload.authority.attempt = MutationAttemptId::from_value(++attempt);
      const auto published = client.publish(payload);
      RP_REQUIRE_HAS_VALUE(published);
      root = published.value().node;
      payload.route_generation = RouteGeneration::from_value(2);
      payload.route_state_digest = Digest::hash("online:2");
      payload.reason = ReasonCode::RouteReplaced;
      payload.root_reason.reset();
      payload.authority.attempt = MutationAttemptId::from_value(++attempt);
      EdgeSpec edge;
      edge.type = EdgeType::Supersedes;
      edge.target = root;
      edge.reason = ReasonCode::RouteReplaced;
      payload.edges.push_back(edge);
      const auto successor = client.publish(payload);
      RP_REQUIRE_HAS_VALUE(successor);
      current = successor.value().node;
    }
  }
  ~ToolCoordinator() {
    if (process.has_value()) {
      process->terminate();
    }
    remove_dir(directory);
  }
  ToolCoordinator(const ToolCoordinator&) = delete;
  ToolCoordinator& operator=(const ToolCoordinator&) = delete;

  [[nodiscard]] ToolRun mutate(const std::string& command, std::uint64_t boot, ProvenanceNodeId target,
                               const std::vector<std::string>& extra = {}) const {
    std::vector<std::string> args{command};
    args.insert(args.end(), extra.begin(), extra.end());
    for (const std::string& arg :
         {std::string("--connect"), address, std::string("--publisher"), std::string("600"),
          std::string("--boot"), std::to_string(boot), std::string("--epoch"), std::string("3"),
          std::string("--route"), key.route.to_string(), std::string("--key"), key.semantic_key,
          std::string("--target"), target.to_string()}) {
      args.push_back(arg);
    }
    return run_tool(directory, args);
  }
};

}  // namespace

RP_TEST(contract_lineage, the_tool_accepts_every_identity) {
  const StoreFile file;
  const ToolRun shown =
      run_tool(file.directory, {"lineage", "show", "--lineage", file.lineage.to_string(), "--store", file.path});
  RP_EXPECT_EQ(shown.code, 0UL);
  RP_EXPECT_TRUE(contains(shown.output, "lineage id=" + file.lineage.to_string() + " "));
}

RP_TEST(contract_lineage, the_tool_names_wrong_command_lines) {
  const StoreFile file;
  const std::string node = file.current.to_string();
  const std::string lineage = file.lineage.to_string();
  // Each of these used to run with the bad part silently dropped.
  const std::vector<std::vector<std::string>> wrong{
      {"cause", "--node", node, "--store", file.path, "--mode", "EVERYTHING"},
      {"cause", "--node", node, "--store", file.path, "--depth", "4294967296"},
      {"cause", "--node", node, "--store", file.path, "--limit", "2x"},
      {"cause", "--node", node, "--store", file.path, "--depth"},
      {"cause", "--node", node, "--store", file.path, "--reason", "ROLLBACK"},
      {"cause", "extra", "--node", node, "--store", file.path},
      {"lineage", "list", "--store", file.path, "--lineage", lineage},
      {"lineage", "list", "--store", "missing", "--store", file.path},
      {"version", "extra"},
  };
  for (const std::vector<std::string>& args : wrong) {
    const ToolRun run = run_tool(file.directory, args);
    std::string line;
    for (const std::string& arg : args) {
      line += " " + arg;
    }
    if (run.code != 2 || !contains(run.output, "outcome=MALFORMED_REQUEST detail=")) {
      RP_FAIL("accepted" + line + " with exit code " + std::to_string(run.code));
    }
  }
  const ToolRun right = run_tool(
      file.directory, {"cause", "--node", node, "--store", file.path, "--mode", "FULL_ANCESTRY", "--depth", "1"});
  RP_EXPECT_EQ(right.code, 0UL);
  RP_EXPECT_TRUE(contains(right.output, "truncated=true"));
}

RP_TEST(contract_lineage, the_tool_marks_a_cut_ancestry) {
  const StoreFile file;
  const std::string node = file.current.to_string();
  const ToolRun cut = run_tool(file.directory, {"ancestry", "--node", node, "--depth", "1", "--store", file.path});
  RP_EXPECT_EQ(cut.code, 0UL);
  RP_EXPECT_TRUE(contains(cut.output, "count=2"));
  RP_EXPECT_TRUE(contains(cut.output, "truncated=true"));
  const ToolRun whole = run_tool(file.directory, {"ancestry", "--node", node, "--store", file.path});
  RP_EXPECT_EQ(whole.code, 0UL);
  RP_EXPECT_TRUE(contains(whole.output, "count=3"));
  RP_EXPECT_FALSE(contains(whole.output, "truncated"));
}

RP_TEST(contract_lineage, the_tool_fails_when_its_output_is_lost) {
  const std::string directory = make_temp_dir("tool-output", scratch_dir());
  const std::string readable = directory + "/readable.txt";
  {
    std::ofstream file(readable, std::ios::binary);
    file << "x";
  }
  // Standard output is a handle that only reads.
  std::string command = "\"" + std::string(RP_RPCTL_EXE) + "\" version 1<\"" + readable + "\"";
#if defined(_WIN32)
  command = "\"" + command + "\"";
#endif
  RP_EXPECT_NE(std::system(command.c_str()), 0);
  RP_EXPECT_EQ(run_tool(directory, {"version"}).code, 0UL);
  remove_dir(directory);
}

RP_TEST(contract_lineage, the_tool_queries_a_coordinator_again_and_again) {
  const ToolCoordinator coordinator;
  const std::string lineage = coordinator.lineage.to_string();
  for (int round = 0; round < 3; ++round) {
    const ToolRun run =
        run_tool(coordinator.directory, {"lineage", "show", "--lineage", lineage, "--connect", coordinator.address});
    RP_EXPECT_EQ(run.code, 0UL);
    if (!contains(run.output, "lineage id=" + lineage + " ")) {
      RP_FAIL("online query failed: " + run.output);
    }
  }
  // A refused session is not an outcome of OK, and a listing that cannot be had is no success.
  const ToolRun refused = run_tool(coordinator.directory, {"lineage", "show", "--lineage", lineage, "--epoch", "2",
                                                           "--connect", coordinator.address});
  RP_EXPECT_EQ(refused.code, 3UL);
  RP_EXPECT_TRUE(contains(refused.output, "outcome=SESSION_REJECTED"));
  const ToolRun list = run_tool(coordinator.directory, {"lineage", "list", "--connect", coordinator.address});
  RP_EXPECT_EQ(list.code, 2UL);
}

RP_TEST(contract_lineage, the_tool_shows_one_record_online) {
  const ToolCoordinator coordinator;
  const std::string node = coordinator.current.to_string();
  const ToolRun shown = run_tool(coordinator.directory,
                                 {"provenance", "show", "--node", node, "--publisher", "600", "--boot", "1",
                                  "--epoch", "3", "--connect", coordinator.address});
  RP_EXPECT_EQ(shown.code, 0UL);
  RP_EXPECT_TRUE(contains(shown.output, "node id=" + node + " "));
  RP_EXPECT_TRUE(contains(shown.output, "count=1"));
}

RP_TEST(contract_lineage, the_tool_supersedes_a_record) {
  const ToolCoordinator coordinator;
  const ToolRun superseded = coordinator.mutate("supersede", 1, coordinator.current,
                                                {"--reason", "ROUTE_REPLACED", "--generation", "3"});
  if (superseded.code != 0 || !contains(superseded.output, "supersede outcome=CREATED")) {
    RP_FAIL("supersede failed: " + superseded.output);
  }
}

RP_TEST(contract_lineage, the_tool_runs_successive_commands_on_one_record) {
  const ToolCoordinator coordinator;
  const ToolRun withdrawn = coordinator.mutate("withdraw", 1, coordinator.current);
  if (withdrawn.code != 0 || !contains(withdrawn.output, "withdraw outcome=CREATED")) {
    RP_FAIL("withdraw failed: " + withdrawn.output);
  }
  const ToolRun revoked = coordinator.mutate("revoke", 2, coordinator.current);
  if (revoked.code != 0 || !contains(revoked.output, "revoke outcome=CREATED")) {
    RP_FAIL("revoke failed: " + revoked.output);
  }
}

RP_TEST(contract_lineage, the_tool_refuses_an_unknown_relation) {
  // It used to record an AUTHORIZED_BY relation instead.
  const ToolCoordinator coordinator;
  const ToolRun linked = coordinator.mutate("link", 1, coordinator.current,
                                            {"--node", coordinator.root.to_string(), "--edge", "AUTHORISED_BY"});
  RP_EXPECT_EQ(linked.code, 2UL);
  RP_EXPECT_TRUE(contains(linked.output, "detail=unknown --edge AUTHORISED_BY"));
}
#endif
