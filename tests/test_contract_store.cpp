// Route Provenance - contract cases of the store: authority, atomic refusals, currentness,
// compaction, bounded explanations and serialised publication.
#include <atomic>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "harness.hpp"
#include "route_provenance/persistence.hpp"
#include "support.hpp"

using namespace rp_test;
using namespace route_provenance;

namespace {

[[nodiscard]] Bindings path_binding(std::uint64_t path, std::uint64_t generation) {
  Bindings bindings;
  PathBinding binding;
  binding.path = PathId::from_value(path);
  binding.generation = PathAuthorityGeneration::from_value(generation);
  binding.decision_digest = Digest::hash("contract-path:" + std::to_string(path));
  bindings.path = binding;
  return bindings;
}

[[nodiscard]] Bindings adaptation_binding(std::uint64_t policy, std::uint64_t evidence) {
  Bindings bindings;
  AdaptationBinding binding;
  binding.decision = AdaptationDecisionId::from_value(3);
  binding.generation = AdaptationGeneration::from_value(1);
  binding.policy = PolicyGeneration::from_value(policy);
  binding.evidence = EvidenceGeneration::from_value(evidence);
  binding.decision_digest = Digest::hash("contract-adaptation");
  bindings.adaptation = binding;
  return bindings;
}

[[nodiscard]] EdgeSpec edge_to(EdgeType type, ProvenanceNodeId target) {
  EdgeSpec edge;
  edge.type = type;
  edge.target = target;
  edge.reason = ReasonCode::RouteReplaced;
  return edge;
}

[[nodiscard]] LineageView view_of(Fixture& fixture, std::uint64_t route, const std::string& name) {
  const auto view = fixture.store.lineage(derive_lineage_id(fixture.key(route, name)));
  RP_REQUIRE_HAS_VALUE(view);
  return view.value();
}

[[nodiscard]] ProvenanceNode record_of(const ProvenanceStore& store, ProvenanceNodeId id) {
  const auto record = store.node(id);
  RP_REQUIRE_HAS_VALUE(record);
  return record.value();
}

/// Everything a refused request must leave alone.
[[nodiscard]] Digest state_of(Fixture& fixture) {
  CanonicalEncoder encoder;
  const auto stats = fixture.store.stats();
  RP_REQUIRE_HAS_VALUE(stats);
  encoder.add_u64(1, stats.value().lineage_count);
  encoder.add_u64(2, stats.value().node_count);
  encoder.add_u64(3, stats.value().edge_count);
  encoder.add_u64(4, stats.value().store_generation.value());
  encoder.add_u64(5, stats.value().epoch.value());
  const auto lineages = fixture.store.list_lineages();
  RP_REQUIRE_HAS_VALUE(lineages);
  for (const LineageView& lineage : lineages.value()) {
    encoder.add_digest(6, lineage.digest);
  }
  return encoder.digest("contract.state");
}

[[nodiscard]] DependencyNotification notice_of(Fixture& fixture, DependencyKind kind) {
  DependencyNotification notice;
  notice.kind = kind;
  notice.authority = fixture.context();
  return notice;
}

[[nodiscard]] CorrectionRequest correction_of(Fixture& fixture, std::uint64_t route,
                                              const std::string& name, ProvenanceNodeId target) {
  CorrectionRequest request;
  request.key = fixture.key(route, name);
  request.target = target;
  request.authority = fixture.context();
  return request;
}

[[nodiscard]] std::uint64_t current_records(Fixture& fixture) {
  const auto stats = fixture.store.stats();
  RP_REQUIRE_HAS_VALUE(stats);
  return stats.value().current_node_count;
}

}  // namespace

// ---------------------------------------------------------------------------
// Authority
// ---------------------------------------------------------------------------

RP_TEST(contract_store, a_session_cannot_publish_beyond_its_registered_scope) {
  Fixture fixture;
  const PublisherId narrow = PublisherId::from_value(2);
  const WorkerBootId boot = WorkerBootId::from_value(20);
  RP_REQUIRE_HAS_VALUE(fixture.store.register_publisher(
      PublisherIdentity{narrow, boot, fixture.epoch}, AuthorityScope::route(RouteId::from_value(1))));
  const auto claim = [&](std::uint64_t route, const std::string& name) {
    PublishRouteRequest request = fixture.route_request(route, name, 1, ReasonCode::InitialRoute);
    request.root_reason = RootReason::InitialPublication;
    request.authority = fixture.other_context(narrow, boot, fixture.epoch);  // claims fabric scope
    return request;
  };
  RP_REQUIRE_HAS_VALUE(fixture.store.publish_route(claim(1, "scope/own")));
  RP_EXPECT_EQ(fixture.store.publish_route(claim(2, "scope/foreign")).outcome(), Outcome::Unauthorized);

  DependencyNotification notice = notice_of(fixture, DependencyKind::PolicyAdvance);
  notice.policy_generation = PolicyGeneration::from_value(4);
  notice.authority = fixture.other_context(narrow, boot, fixture.epoch);
  RP_EXPECT_EQ(fixture.store.notify_dependency(notice).outcome(), Outcome::Unauthorized);

  RP_REQUIRE_HAS_VALUE(fixture.publish_root(3, "scope/third"));
  RP_EXPECT_EQ(fixture.store
                   .compact(view_of(fixture, 3, "scope/third").id,
                            fixture.other_context(narrow, boot, fixture.epoch))
                   .outcome(),
               Outcome::Unauthorized);
  RP_EXPECT_EQ(fixture.store
                   .fence_publisher(fixture.publisher, fixture.boot,
                                    fixture.other_context(narrow, boot, fixture.epoch))
                   .outcome(),
               Outcome::Unauthorized);
  RP_EXPECT_TRUE(fixture.store.is_publisher_live(fixture.publisher, fixture.boot));
}

RP_TEST(contract_store, a_refused_registration_does_not_establish_the_epoch) {
  ProvenanceStore store;
  const PublisherIdentity stray{PublisherId::from_value(9), WorkerBootId::from_value(9),
                                CoordinatorEpoch::from_value(7)};
  RP_EXPECT_EQ(store.register_publisher(stray, AuthorityScope::none()).outcome(), Outcome::Unauthorized);
  const auto marks = store.watermarks();
  RP_REQUIRE_HAS_VALUE(marks);
  RP_EXPECT_FALSE(marks.value().epoch.valid());
  RP_EXPECT_EQ(store
                   .register_publisher(PublisherIdentity{PublisherId::from_value(1),
                                                         WorkerBootId::from_value(1),
                                                         CoordinatorEpoch::from_value(1)},
                                       AuthorityScope::fabric())
                   .outcome(),
               Outcome::Ok);
}

RP_TEST(contract_store, epoch_authority_is_established_once_after_a_recovery) {
  const std::string directory = make_temp_dir("contract-epoch", scratch_dir());
  const std::string path = directory + "/store.rpstore";
  Fixture fixture;
  RP_REQUIRE_HAS_VALUE(fixture.publish_root(1, "epoch/once"));
  RP_REQUIRE_TRUE(fixture.store.save(path).is_ok());
  ProvenanceStore restored;
  RP_REQUIRE_TRUE(!outcome_is_rejection(restored.load(path).outcome()));
  RP_REQUIRE_HAS_VALUE(restored.register_publisher(
      PublisherIdentity{fixture.publisher, WorkerBootId::from_value(2), CoordinatorEpoch::from_value(1)},
      AuthorityScope::fabric()));
  // The coordinator runs under epoch 1 now: another registration cannot advance it.
  RP_EXPECT_EQ(restored
                   .register_publisher(PublisherIdentity{PublisherId::from_value(5),
                                                         WorkerBootId::from_value(5),
                                                         CoordinatorEpoch::from_value(9)},
                                       AuthorityScope::fabric())
                   .outcome(),
               Outcome::StaleEpoch);
  const auto marks = restored.watermarks();
  RP_REQUIRE_HAS_VALUE(marks);
  RP_EXPECT_EQ(marks.value().epoch.value(), 1ULL);
  remove_dir(directory);
}

RP_TEST(contract_store, ended_and_replaced_sessions_do_not_use_up_max_publishers) {
  Limits limits = Limits::defaults();
  limits.max_publishers = 2;
  Fixture fixture(limits);
  const PublisherId worker = PublisherId::from_value(2);
  const auto join = [&fixture](PublisherId publisher, std::uint64_t boot) {
    return fixture.store
        .register_publisher(PublisherIdentity{publisher, WorkerBootId::from_value(boot), fixture.epoch},
                            AuthorityScope::fabric())
        .outcome();
  };
  for (std::uint64_t boot = 10; boot < 16; ++boot) {
    // The table is full, but a restarted worker replaces its own session.
    RP_EXPECT_EQ(join(worker, boot), Outcome::Ok);
  }
  // So does a session that is already registered, while a fenced boot and a third publisher
  // stay out.
  RP_EXPECT_EQ(join(worker, 15), Outcome::Ok);
  RP_EXPECT_EQ(join(worker, 10), Outcome::StaleWorker);
  RP_EXPECT_EQ(join(PublisherId::from_value(3), 30), Outcome::ResourceLimit);
}

RP_TEST(contract_store, a_worker_fence_notification_is_permanent) {
  Fixture fixture;
  const PublisherIdentity worker{PublisherId::from_value(2), WorkerBootId::from_value(2), fixture.epoch};
  RP_REQUIRE_HAS_VALUE(fixture.store.register_publisher(worker, AuthorityScope::fabric()));
  DependencyNotification notice = notice_of(fixture, DependencyKind::WorkerFence);
  notice.publisher = worker.publisher;
  notice.boot = worker.boot;
  RP_REQUIRE_TRUE(!outcome_is_rejection(fixture.store.notify_dependency(notice).outcome()));
  RP_EXPECT_EQ(fixture.store.register_publisher(worker, AuthorityScope::fabric()).outcome(),
               Outcome::StaleWorker);
}

RP_TEST(contract_store, a_refused_worker_fence_changes_nothing) {
  Fixture fixture;
  RP_REQUIRE_HAS_VALUE(fixture.publish_root(1, "fence/refused"));
  const Digest before = state_of(fixture);
  DependencyNotification notice = notice_of(fixture, DependencyKind::WorkerFence);
  notice.publisher = PublisherId::from_value(77);
  notice.boot = WorkerBootId::from_value(77);
  RP_EXPECT_EQ(fixture.store.notify_dependency(notice).outcome(), Outcome::NodeNotFound);
  RP_EXPECT_EQ(state_of(fixture), before);
}

// ---------------------------------------------------------------------------
// Refusals leave the store unchanged
// ---------------------------------------------------------------------------

RP_TEST(contract_store, a_refused_publication_leaves_no_lineage_behind) {
  Limits limits = Limits::defaults();
  limits.max_lineages = 1;
  Fixture fixture(limits);
  // Neither an orphan generation nor an action against a missing record creates a lineage.
  RP_EXPECT_EQ(fixture.publish(1, "ghost/one", 2, ReasonCode::RouteReplaced).outcome(),
               Outcome::InvalidDerivation);
  const auto stats = fixture.store.stats();
  RP_REQUIRE_HAS_VALUE(stats);
  RP_EXPECT_EQ(stats.value().lineage_count, 0ULL);
  RP_EXPECT_EQ(fixture.store
                   .withdraw(fixture.administrative(2, "ghost/two", ProvenanceNodeId::from_value(5),
                                                    ReasonCode::AdminWithdrawal))
                   .outcome(),
               Outcome::NodeNotFound);
  RP_EXPECT_EQ(fixture.store.lineage_for_route(RouteId::from_value(1)).outcome(), Outcome::LineageNotFound);
  RP_EXPECT_EQ(fixture.publish_root(3, "ghost/real").outcome(), Outcome::Created);
}

RP_TEST(contract_store, a_publication_over_the_degree_limits_changes_nothing) {
  Limits limits = Limits::defaults();
  limits.max_parents_per_node = 1;
  limits.max_children_per_node = 1;
  Fixture fixture(limits);
  const auto root = fixture.publish_root(1, "degree/children");
  RP_REQUIRE_HAS_VALUE(root);
  RP_REQUIRE_HAS_VALUE(fixture.publish_successor(1, "degree/children", 2, ReasonCode::RouteReplaced));
  const Digest before = state_of(fixture);
  // The root already has its only child.
  const auto second_child =
      fixture.publish(1, "degree/children", 3, ReasonCode::RouteReplaced, std::nullopt,
                      {edge_to(EdgeType::DerivedFrom, root.value().node)});
  RP_EXPECT_EQ(second_child.outcome(), Outcome::ResourceLimit);
  RP_EXPECT_EQ(state_of(fixture), before);
  // A record with two causes exceeds its own bound.
  const ProvenanceNodeId current = view_of(fixture, 1, "degree/children").current_node;
  const auto two_causes =
      fixture.publish(1, "degree/children", 3, ReasonCode::RouteReplaced, std::nullopt,
                      {edge_to(EdgeType::Supersedes, current), edge_to(EdgeType::Replaces, current)});
  RP_EXPECT_EQ(two_causes.outcome(), Outcome::ResourceLimit);
  RP_EXPECT_EQ(state_of(fixture), before);
}

RP_TEST(contract_store, exhausted_generations_refuse_before_anything_changes) {
  const std::string directory = make_temp_dir("contract-exhausted", scratch_dir());
  const std::string path = directory + "/store.rpstore";
  Fixture fixture;
  RP_REQUIRE_HAS_VALUE(fixture.publish_root(1, "exhausted/one"));
  auto image = fixture.store.export_image();
  RP_REQUIRE_HAS_VALUE(image);
  image.value().watermarks.store_generation =
      ProvenanceGeneration::from_value(std::numeric_limits<std::uint64_t>::max());
  RP_REQUIRE_TRUE(write_store_image_atomic(image.value(), path, Limits::defaults()).is_ok());
  Fixture restored;
  RP_REQUIRE_TRUE(!outcome_is_rejection(restored.store.load(path).outcome()));
  restored.boot = WorkerBootId::from_value(2);
  RP_REQUIRE_HAS_VALUE(restored.store.register_publisher(
      PublisherIdentity{restored.publisher, restored.boot, restored.epoch}, AuthorityScope::fabric()));
  restored.attempt = 100;
  const Digest before = state_of(restored);
  RP_EXPECT_EQ(restored.publish_successor(1, "exhausted/one", 2, ReasonCode::RouteReplaced).outcome(),
               Outcome::ResourceLimit);
  RP_EXPECT_EQ(state_of(restored), before);
  DependencyNotification notice = notice_of(restored, DependencyKind::PolicyAdvance);
  notice.policy_generation = PolicyGeneration::from_value(3);
  RP_EXPECT_EQ(restored.store.notify_dependency(notice).outcome(), Outcome::ResourceLimit);
  const auto marks = restored.store.watermarks();
  RP_REQUIRE_HAS_VALUE(marks);
  RP_EXPECT_FALSE(marks.value().policy_generation.valid());
  remove_dir(directory);
}

RP_TEST(contract_store, evidence_beyond_the_store_limit_is_refused) {
  Limits limits = Limits::defaults();
  limits.max_evidence_entries = 1;
  Fixture fixture(limits);
  const auto evidence = EvidenceVector::create(
      {{EvidenceField::TopologyGeneration, 1}, {EvidenceField::PortGeneration, 1}}, Limits::defaults());
  RP_REQUIRE_HAS_VALUE(evidence);
  PublishRouteRequest request = fixture.route_request(1, "evidence/limit", 1, ReasonCode::InitialRoute);
  request.root_reason = RootReason::InitialPublication;
  request.evidence = evidence.value();
  RP_EXPECT_EQ(fixture.store.publish_route(request).outcome(), Outcome::ResourceLimit);
}

// ---------------------------------------------------------------------------
// Derivations and repeated requests
// ---------------------------------------------------------------------------

RP_TEST(contract_store, a_generation_needs_a_predecessor_and_not_just_any_edge) {
  Fixture fixture;
  RP_REQUIRE_HAS_VALUE(fixture.publish_root(1, "chain/cause"));
  DeclarationRequest declaration = fixture.declaration(1, "chain/cause", NodeKind::PathAuthorization);
  declaration.bindings = path_binding(7, 1);
  const auto declared = fixture.store.declare(declaration);
  RP_REQUIRE_HAS_VALUE(declared);
  const auto detached = fixture.publish(1, "chain/cause", 2, ReasonCode::RouteReplaced, std::nullopt,
                                        {edge_to(EdgeType::AuthorizedBy, declared.value().node)});
  RP_EXPECT_EQ(detached.outcome(), Outcome::InvalidDerivation);
  const auto chain = fixture.store.predecessor_chain(view_of(fixture, 1, "chain/cause").current_node,
                                                     TraversalBounds{});
  RP_REQUIRE_HAS_VALUE(chain);
  RP_EXPECT_TRUE(chain.value().nodes.back().node.is_root());
}

RP_TEST(contract_store, a_route_publication_cannot_claim_an_administrative_action) {
  const EdgeType actions[] = {EdgeType::RevokedBy,   EdgeType::RetiredBy, EdgeType::Withdraws,
                              EdgeType::Revalidates, EdgeType::Corrects,  EdgeType::Invalidates};
  for (const EdgeType type : actions) {
    Fixture fixture;
    const auto root = fixture.publish_root(1, "action/claimed");
    RP_REQUIRE_HAS_VALUE(root);
    const Digest before = state_of(fixture);
    const auto claimed = fixture.publish(1, "action/claimed", 2, ReasonCode::RouteReplaced, std::nullopt,
                                         {edge_to(EdgeType::Supersedes, root.value().node),
                                          edge_to(type, root.value().node)});
    RP_EXPECT_EQ(claimed.outcome(), Outcome::InvalidDerivation);
    RP_EXPECT_EQ(state_of(fixture), before);
  }
}

RP_TEST(contract_store, another_derivation_of_the_same_generation_is_a_conflict) {
  Fixture fixture;
  const auto root = fixture.publish_root(1, "derivation/other");
  RP_REQUIRE_HAS_VALUE(root);
  PublishRouteRequest request =
      fixture.route_request(1, "derivation/other", 2, ReasonCode::RouteReplaced);
  request.edges = {edge_to(EdgeType::Supersedes, root.value().node)};
  RP_REQUIRE_HAS_VALUE(fixture.store.publish_route(request));
  request.authority.attempt = fixture.next_attempt();
  RP_EXPECT_EQ(fixture.store.publish_route(request).outcome(), Outcome::Duplicate);
  request.authority.attempt = fixture.next_attempt();
  request.edges = {edge_to(EdgeType::RolledBackFrom, root.value().node)};
  RP_EXPECT_EQ(fixture.store.publish_route(request).outcome(), Outcome::Conflict);
}

RP_TEST(contract_store, a_repeated_link_attempt_with_another_relation_is_a_conflict) {
  Fixture fixture;
  const auto root = fixture.publish_root(1, "link/attempt");
  RP_REQUIRE_HAS_VALUE(root);
  DeclarationRequest declaration = fixture.declaration(1, "link/attempt", NodeKind::PathAuthorization);
  declaration.bindings = path_binding(7, 1);
  const auto declared = fixture.store.declare(declaration);
  RP_REQUIRE_HAS_VALUE(declared);
  LinkDerivationRequest link;
  link.key = fixture.key(1, "link/attempt");
  link.type = EdgeType::AuthorizedBy;
  link.from = root.value().node;
  link.to = declared.value().node;
  link.authority = fixture.context();
  RP_REQUIRE_HAS_VALUE(fixture.store.link_derivation(link));
  RP_EXPECT_EQ(fixture.store.link_derivation(link).outcome(), Outcome::Idempotent);
  LinkDerivationRequest other = link;
  other.type = EdgeType::SelectedFrom;
  RP_EXPECT_EQ(fixture.store.link_derivation(other).outcome(), Outcome::Conflict);
}

RP_TEST(contract_store, a_link_is_reported_and_recorded_once) {
  Fixture fixture;
  const auto root = fixture.publish_root(1, "link/once");
  RP_REQUIRE_HAS_VALUE(root);
  DeclarationRequest declaration = fixture.declaration(1, "link/once", NodeKind::PathAuthorization);
  declaration.bindings = path_binding(7, 1);
  const auto declared = fixture.store.declare(declaration);
  RP_REQUIRE_HAS_VALUE(declared);
  LinkDerivationRequest link;
  link.key = fixture.key(1, "link/once");
  link.type = EdgeType::AuthorizedBy;
  link.from = root.value().node;
  link.to = declared.value().node;
  link.authority = fixture.context();
  const auto linked = fixture.store.link_derivation(link);
  RP_REQUIRE_HAS_VALUE(linked);
  RP_EXPECT_EQ(linked.value().edges.size(), 1U);
  // The same derivation under another attempt is a duplicate, not a second edge.
  link.authority.attempt = fixture.next_attempt();
  RP_EXPECT_EQ(fixture.store.link_derivation(link).outcome(), Outcome::Duplicate);
  RP_EXPECT_EQ(view_of(fixture, 1, "link/once").edge_count, 1ULL);
}

RP_TEST(contract_store, a_stale_adaptation_cannot_become_the_current_record) {
  Fixture fixture;
  DependencyNotification policy = notice_of(fixture, DependencyKind::PolicyAdvance);
  policy.policy_generation = PolicyGeneration::from_value(3);
  RP_REQUIRE_TRUE(!outcome_is_rejection(fixture.store.notify_dependency(policy).outcome()));
  DependencyNotification evidence = notice_of(fixture, DependencyKind::EvidenceAdvance);
  evidence.evidence_generation = EvidenceGeneration::from_value(4);
  RP_REQUIRE_TRUE(!outcome_is_rejection(fixture.store.notify_dependency(evidence).outcome()));
  const auto root = fixture.publish_root(1, "adaptation/stale");
  RP_REQUIRE_HAS_VALUE(root);
  const auto attempt = [&](std::uint64_t policy_generation, std::uint64_t evidence_generation) {
    return fixture
        .publish_successor(1, "adaptation/stale", 2, ReasonCode::AdaptiveChange,
                           adaptation_binding(policy_generation, evidence_generation))
        .outcome();
  };
  RP_EXPECT_EQ(attempt(2, 4), Outcome::StalePolicy);
  RP_EXPECT_EQ(attempt(3, 3), Outcome::StaleEvidence);
  RP_EXPECT_EQ(attempt(4, 4), Outcome::InvalidSourceGeneration);
  RP_EXPECT_EQ(attempt(3, 5), Outcome::InvalidSourceGeneration);
  RP_EXPECT_EQ(record_of(fixture.store, root.value().node).currentness, Currentness::Current);
  RP_EXPECT_EQ(attempt(3, 4), Outcome::Created);
}

// ---------------------------------------------------------------------------
// Currentness
// ---------------------------------------------------------------------------

RP_TEST(contract_store, revalidation_under_the_new_epoch_holds_for_that_epoch) {
  Fixture fixture;
  const auto root = fixture.publish_root(1, "revalidate/epoch");
  RP_REQUIRE_HAS_VALUE(root);
  const auto advance = [&fixture](std::uint64_t epoch) {
    const CoordinatorEpoch next = CoordinatorEpoch::from_value(epoch);
    const Status advanced = fixture.store.advance_epoch(next, fixture.context());
    RP_REQUIRE_TRUE(!outcome_is_rejection(advanced.outcome()));
    fixture.epoch = next;
  };
  advance(2);
  RP_REQUIRE_HAS_VALUE(fixture.store.revalidate(fixture.administrative(
      1, "revalidate/epoch", root.value().node, ReasonCode::RecoveryRevalidation)));
  RP_EXPECT_EQ(record_of(fixture.store, root.value().node).currentness, Currentness::Current);
  advance(3);
  RP_EXPECT_EQ(record_of(fixture.store, root.value().node).currentness, Currentness::StaleEpoch);
}

RP_TEST(contract_store, a_historical_record_cannot_be_revalidated) {
  Fixture fixture;
  const auto root = fixture.publish_root(1, "revalidate/history");
  RP_REQUIRE_HAS_VALUE(root);
  RP_REQUIRE_HAS_VALUE(fixture.publish_successor(1, "revalidate/history", 2, ReasonCode::RouteReplaced));
  const Digest before = state_of(fixture);
  RP_EXPECT_EQ(fixture.store
                   .revalidate(fixture.administrative(1, "revalidate/history", root.value().node,
                                                      ReasonCode::RecoveryRevalidation))
                   .outcome(),
               Outcome::InvalidDerivation);
  RP_EXPECT_EQ(state_of(fixture), before);
}

RP_TEST(contract_store, revalidation_does_not_promote_an_unlinked_declaration) {
  Fixture fixture;
  DeclarationRequest declaration =
      fixture.declaration(1, "revalidate/declared", NodeKind::PathAuthorization);
  declaration.bindings = path_binding(7, 1);
  const auto declared = fixture.store.declare(declaration);
  RP_REQUIRE_HAS_VALUE(declared);
  RP_REQUIRE_HAS_VALUE(fixture.store.revalidate(fixture.administrative(
      1, "revalidate/declared", declared.value().node, ReasonCode::RecoveryRevalidation)));
  RP_EXPECT_EQ(record_of(fixture.store, declared.value().node).lifecycle, NodeLifecycle::Declared);
}

RP_TEST(contract_store, a_late_withdrawal_does_not_contradict_the_current_record) {
  Fixture fixture;
  const auto root = fixture.publish_root(1, "withdraw/late");
  RP_REQUIRE_HAS_VALUE(root);
  RP_REQUIRE_HAS_VALUE(fixture.publish_successor(1, "withdraw/late", 2, ReasonCode::RouteReplaced));
  const Digest before = state_of(fixture);
  RP_EXPECT_EQ(fixture.store
                   .withdraw(fixture.administrative(1, "withdraw/late", root.value().node,
                                                    ReasonCode::AdminWithdrawal))
                   .outcome(),
               Outcome::InvalidDerivation);
  RP_EXPECT_EQ(state_of(fixture), before);
  RP_EXPECT_EQ(view_of(fixture, 1, "withdraw/late").lifecycle, LineageLifecycle::Active);
}

RP_TEST(contract_store, a_correction_does_not_revive_a_withdrawn_route) {
  Fixture fixture;
  const auto root = fixture.publish_root(1, "withdraw/corrected");
  RP_REQUIRE_HAS_VALUE(root);
  RP_REQUIRE_HAS_VALUE(fixture.store.withdraw(fixture.administrative(
      1, "withdraw/corrected", root.value().node, ReasonCode::AdminWithdrawal)));
  const auto corrected =
      fixture.store.correct(correction_of(fixture, 1, "withdraw/corrected", root.value().node));
  RP_REQUIRE_HAS_VALUE(corrected);
  const LineageView view = view_of(fixture, 1, "withdraw/corrected");
  RP_EXPECT_EQ(view.lifecycle, LineageLifecycle::Withdrawn);
  RP_EXPECT_EQ(view.current_node, corrected.value().node);
  RP_EXPECT_EQ(view.current_currentness, Currentness::HistoricalOnly);
  RP_EXPECT_EQ(record_of(fixture.store, corrected.value().node).lifecycle, NodeLifecycle::Historical);
}

RP_TEST(contract_store, a_record_is_corrected_once_and_stays_the_only_current_one) {
  Fixture fixture;
  const auto root = fixture.publish_root(1, "correct/twice");
  RP_REQUIRE_HAS_VALUE(root);
  const auto first = fixture.store.correct(correction_of(fixture, 1, "correct/twice", root.value().node));
  RP_REQUIRE_HAS_VALUE(first);
  RP_EXPECT_EQ(fixture.store.correct(correction_of(fixture, 1, "correct/twice", root.value().node)).outcome(),
               Outcome::InvalidDerivation);
  RP_EXPECT_EQ(current_records(fixture), 1ULL);
  RP_REQUIRE_HAS_VALUE(
      fixture.store.correct(correction_of(fixture, 1, "correct/twice", first.value().node)));
  RP_EXPECT_EQ(current_records(fixture), 1ULL);
}

RP_TEST(contract_store, a_correction_does_not_promote_an_unlinked_declaration) {
  Fixture fixture;
  DeclarationRequest declaration = fixture.declaration(1, "correct/declared", NodeKind::PathAuthorization);
  declaration.bindings = path_binding(7, 1);
  const auto declared = fixture.store.declare(declaration);
  RP_REQUIRE_HAS_VALUE(declared);
  CorrectionRequest request = correction_of(fixture, 1, "correct/declared", declared.value().node);
  // Without the binding that names the authority the replacement would declare nothing.
  RP_EXPECT_EQ(fixture.store.correct(request).outcome(), Outcome::MalformedRequest);
  request.bindings = path_binding(8, 1);
  request.authority = fixture.context();
  const auto corrected = fixture.store.correct(request);
  RP_REQUIRE_HAS_VALUE(corrected);
  RP_EXPECT_EQ(record_of(fixture.store, corrected.value().node).lifecycle, NodeLifecycle::Declared);
}

RP_TEST(contract_store, a_correction_that_cannot_keep_its_predecessors_is_refused) {
  Limits limits = Limits::defaults();
  limits.max_edges_per_lineage = 2;
  limits.max_parents_per_node = 2;
  limits.max_children_per_node = 2;
  Fixture fixture(limits);
  RP_REQUIRE_HAS_VALUE(fixture.publish_root(1, "correct/bound"));
  RP_REQUIRE_HAS_VALUE(fixture.publish_successor(1, "correct/bound", 2, ReasonCode::RouteReplaced));
  const Digest before = state_of(fixture);
  // One edge is left: enough for CORRECTS, not for the predecessor of the corrected record.
  const auto corrected = fixture.store.correct(
      correction_of(fixture, 1, "correct/bound", view_of(fixture, 1, "correct/bound").current_node));
  RP_EXPECT_EQ(corrected.outcome(), Outcome::ResourceLimit);
  RP_EXPECT_EQ(state_of(fixture), before);
}

RP_TEST(contract_store, a_retired_lineage_has_no_current_record) {
  Fixture fixture;
  DeclarationRequest declaration = fixture.declaration(1, "ended/retired", NodeKind::PathAuthorization);
  declaration.bindings = path_binding(7, 1);
  const auto declared = fixture.store.declare(declaration);
  RP_REQUIRE_HAS_VALUE(declared);
  PublishRouteRequest request = fixture.route_request(1, "ended/retired", 1, ReasonCode::InitialRoute);
  request.root_reason = RootReason::InitialPublication;
  request.edges = {edge_to(EdgeType::AuthorizedBy, declared.value().node)};
  const auto root = fixture.store.publish_route(request);
  RP_REQUIRE_HAS_VALUE(root);
  RP_REQUIRE_HAS_VALUE(fixture.store.retire(
      fixture.administrative(1, "ended/retired", root.value().node, ReasonCode::Retirement)));
  RP_EXPECT_EQ(record_of(fixture.store, declared.value().node).currentness, Currentness::HistoricalOnly);
  RP_EXPECT_EQ(current_records(fixture), 0ULL);
}

RP_TEST(contract_store, a_revoked_lineage_has_no_current_record) {
  Fixture fixture;
  const auto root = fixture.publish_root(1, "ended/revoked");
  RP_REQUIRE_HAS_VALUE(root);
  RP_REQUIRE_HAS_VALUE(fixture.publish_successor(1, "ended/revoked", 2, ReasonCode::RouteReplaced));
  // The act names the first generation, but it revokes the whole lineage.
  RP_REQUIRE_HAS_VALUE(fixture.store.revoke(
      fixture.administrative(1, "ended/revoked", root.value().node, ReasonCode::Revocation)));
  const LineageView view = view_of(fixture, 1, "ended/revoked");
  RP_EXPECT_EQ(view.lifecycle, LineageLifecycle::Revoked);
  RP_EXPECT_EQ(view.current_currentness, Currentness::HistoricalOnly);
  RP_EXPECT_EQ(current_records(fixture), 0ULL);
}

RP_TEST(contract_store, a_binding_ahead_of_the_first_announcement_is_stale_at_once) {
  Fixture fixture;
  const auto root = fixture.publish(1, "announce/ahead", 1, ReasonCode::InitialRoute,
                                    RootReason::InitialPublication, {}, path_binding(5, 15));
  RP_REQUIRE_HAS_VALUE(root);
  DependencyNotification notice = notice_of(fixture, DependencyKind::PathAuthorityAdvance);
  notice.path_authority_generation = PathAuthorityGeneration::from_value(13);
  RP_REQUIRE_TRUE(!outcome_is_rejection(fixture.store.notify_dependency(notice).outcome()));
  RP_EXPECT_EQ(record_of(fixture.store, root.value().node).currentness, Currentness::StalePathAuthority);
  notice.authority = fixture.context();
  notice.path_authority_generation = PathAuthorityGeneration::from_value(15);
  RP_REQUIRE_TRUE(!outcome_is_rejection(fixture.store.notify_dependency(notice).outcome()));
  RP_EXPECT_EQ(record_of(fixture.store, root.value().node).currentness, Currentness::Current);
}

RP_TEST(contract_store, a_refused_session_commit_is_not_reported_as_committed) {
  Fixture fixture;
  const auto root = fixture.publish_root(1, "session/refused");
  RP_REQUIRE_HAS_VALUE(root);
  PublishRouteRequest request = fixture.route_request(1, "session/refused", 2, ReasonCode::RouteReplaced);
  request.edges = {edge_to(EdgeType::Supersedes, root.value().node)};
  auto session = fixture.store.begin_publication(request);
  RP_REQUIRE_HAS_VALUE(session);
  RP_REQUIRE_HAS_VALUE(fixture.publish_root(2, "session/other"));
  RP_EXPECT_EQ(session.value().commit().outcome(), Outcome::StaleStoreGeneration);
  RP_EXPECT_FALSE(session.value().committed());
}

// ---------------------------------------------------------------------------
// Compaction and bounded answers
// ---------------------------------------------------------------------------

RP_TEST(contract_store, compaction_protects_the_ancestry_beyond_the_query_bound) {
  Limits limits = Limits::defaults();
  limits.max_query_results = 2;
  limits.max_explanation_nodes = 2;
  Fixture fixture(limits);
  RP_REQUIRE_HAS_VALUE(fixture.publish_root(1, "compact/bound"));
  for (std::uint64_t generation = 2; generation <= 6; ++generation) {
    RP_REQUIRE_HAS_VALUE(
        fixture.publish_successor(1, "compact/bound", generation, ReasonCode::RouteReplaced));
  }
  CompactOptions options;
  options.retain_explanation_depth = 3;
  const auto compacted =
      fixture.store.compact(view_of(fixture, 1, "compact/bound").id, fixture.context(), options);
  RP_REQUIRE_HAS_VALUE(compacted);
  RP_EXPECT_EQ(compacted.value().compacted, 2ULL);
  for (std::uint64_t generation = 3; generation <= 6; ++generation) {
    const auto record =
        fixture.store.route_node(RouteId::from_value(1), RouteGeneration::from_value(generation));
    RP_REQUIRE_HAS_VALUE(record);
    RP_EXPECT_EQ(record.value().kind, NodeKind::RouteGeneration);
  }
}

RP_TEST(contract_store, compaction_does_not_make_an_invalid_record_valid) {
  Fixture fixture;
  const auto root = fixture.publish_root(1, "compact/invalid");
  RP_REQUIRE_HAS_VALUE(root);
  RP_REQUIRE_HAS_VALUE(fixture.publish_successor(1, "compact/invalid", 2, ReasonCode::RouteReplaced));
  RP_REQUIRE_HAS_VALUE(fixture.publish_successor(1, "compact/invalid", 3, ReasonCode::RouteReplaced));
  RP_REQUIRE_HAS_VALUE(fixture.store.invalidate(
      fixture.administrative(1, "compact/invalid", root.value().node, ReasonCode::Invalidation)));
  CompactOptions options;
  options.retain_explanation_depth = 1;
  const auto compacted =
      fixture.store.compact(view_of(fixture, 1, "compact/invalid").id, fixture.context(), options);
  RP_REQUIRE_HAS_VALUE(compacted);
  RP_EXPECT_EQ(compacted.value().compacted, 1ULL);
  const ProvenanceNode summary = record_of(fixture.store, root.value().node);
  RP_EXPECT_EQ(summary.kind, NodeKind::CompactedSummary);
  RP_EXPECT_FALSE(node_is_historically_valid(summary));
}

RP_TEST(contract_store, a_summary_does_not_answer_for_bindings_it_no_longer_carries) {
  Fixture fixture;
  const auto root = fixture.publish(1, "compact/bindings", 1, ReasonCode::InitialRoute,
                                    RootReason::InitialPublication, {}, path_binding(9, 1));
  RP_REQUIRE_HAS_VALUE(root);
  RP_REQUIRE_HAS_VALUE(fixture.publish_successor(1, "compact/bindings", 2, ReasonCode::RouteReplaced));
  RP_REQUIRE_HAS_VALUE(fixture.publish_successor(1, "compact/bindings", 3, ReasonCode::RouteReplaced));
  CompactOptions options;
  options.retain_explanation_depth = 1;
  const auto compacted =
      fixture.store.compact(view_of(fixture, 1, "compact/bindings").id, fixture.context(), options);
  RP_REQUIRE_HAS_VALUE(compacted);
  RP_EXPECT_EQ(compacted.value().compacted, 1ULL);
  // As after a restart, the reverse lookups agree with the records.
  const auto bound = fixture.store.routes_derived_from_path(PathId::from_value(9), TraversalBounds{});
  RP_REQUIRE_HAS_VALUE(bound);
  RP_EXPECT_EQ(bound.value().size(), 0U);
  const auto summary = fixture.store.route_node(RouteId::from_value(1), RouteGeneration::from_value(1));
  RP_REQUIRE_HAS_VALUE(summary);
  RP_EXPECT_EQ(summary.value().id, root.value().node);
}

RP_TEST(contract_store, a_declaration_without_a_generation_does_not_block_compaction) {
  Fixture fixture;
  RP_REQUIRE_HAS_VALUE(fixture.publish_root(1, "compact/declared"));
  DeclarationRequest declaration = fixture.declaration(1, "compact/declared", NodeKind::PathAuthorization);
  declaration.bindings = path_binding(7, 1);
  const auto declared = fixture.store.declare(declaration);
  RP_REQUIRE_HAS_VALUE(declared);
  RP_REQUIRE_HAS_VALUE(fixture.store.invalidate(fixture.administrative(
      1, "compact/declared", declared.value().node, ReasonCode::Invalidation)));
  RP_REQUIRE_HAS_VALUE(fixture.publish_successor(1, "compact/declared", 2, ReasonCode::RouteReplaced));
  RP_REQUIRE_HAS_VALUE(fixture.publish_successor(1, "compact/declared", 3, ReasonCode::RouteReplaced));
  CompactOptions options;
  options.retain_explanation_depth = 1;
  const auto compacted =
      fixture.store.compact(view_of(fixture, 1, "compact/declared").id, fixture.context(), options);
  RP_REQUIRE_HAS_VALUE(compacted);
  RP_EXPECT_EQ(compacted.value().compacted, 1ULL);
}

RP_TEST(contract_store, an_explanation_is_never_wider_than_the_limit) {
  Limits limits = Limits::defaults();
  limits.max_explanation_nodes = 2;
  Fixture fixture(limits);
  RP_REQUIRE_HAS_VALUE(fixture.publish_root(1, "explain/wide"));
  for (std::uint64_t generation = 2; generation <= 6; ++generation) {
    RP_REQUIRE_HAS_VALUE(
        fixture.publish_successor(1, "explain/wide", generation, ReasonCode::RouteReplaced));
  }
  const auto widened = fixture.store.explain(ExplainRequest{
      view_of(fixture, 1, "explain/wide").current_node, ExplainMode::FullAncestry, 0, 100});
  RP_REQUIRE_HAS_VALUE(widened);
  RP_EXPECT_EQ(widened.value().steps.size(), 2U);
  RP_EXPECT_TRUE(widened.value().truncated);
}

RP_TEST(contract_store, a_narrow_explanation_keeps_the_nearest_cause) {
  Fixture fixture;
  RP_REQUIRE_HAS_VALUE(fixture.publish_root(1, "explain/narrow"));
  RP_REQUIRE_HAS_VALUE(fixture.publish_successor(1, "explain/narrow", 2, ReasonCode::RouteReplaced));
  RP_REQUIRE_HAS_VALUE(fixture.publish_successor(1, "explain/narrow", 3, ReasonCode::RouteReplaced));
  const ProvenanceNodeId current = view_of(fixture, 1, "explain/narrow").current_node;
  const auto narrowed = fixture.store.explain(ExplainRequest{current, ExplainMode::FullAncestry, 0, 1});
  RP_REQUIRE_HAS_VALUE(narrowed);
  RP_REQUIRE_TRUE(narrowed.value().steps.size() == 1U);
  RP_EXPECT_EQ(narrowed.value().steps.front().from, current);
  RP_EXPECT_TRUE(narrowed.value().truncated);
}

RP_TEST(contract_store, a_filtered_snapshot_has_no_edges_to_missing_records) {
  Fixture fixture;
  RP_REQUIRE_HAS_VALUE(fixture.publish_root(1, "snapshot/filtered"));
  RP_REQUIRE_HAS_VALUE(fixture.publish_successor(1, "snapshot/filtered", 2, ReasonCode::RouteReplaced));
  SnapshotOptions options;
  options.include_historical = false;
  const auto snapshot = fixture.store.snapshot(view_of(fixture, 1, "snapshot/filtered").id, options);
  RP_REQUIRE_HAS_VALUE(snapshot);
  RP_EXPECT_EQ(snapshot.value().nodes.size(), 1U);
  for (const ProvenanceEdge& edge : snapshot.value().edges) {
    RP_EXPECT_TRUE(snapshot.value().find_node(edge.from) != nullptr);
    RP_EXPECT_TRUE(snapshot.value().find_node(edge.to) != nullptr);
  }
}

RP_TEST(contract_store, a_route_with_two_lineages_has_one_answer) {
  // The answer does not depend on which of the two lineages was created last.
  Fixture forward;
  RP_REQUIRE_HAS_VALUE(forward.publish_root(1, "shared/a"));
  RP_REQUIRE_HAS_VALUE(forward.publish_root(1, "shared/b"));
  Fixture backward;
  RP_REQUIRE_HAS_VALUE(backward.publish_root(1, "shared/b"));
  RP_REQUIRE_HAS_VALUE(backward.publish_root(1, "shared/a"));
  const auto first = forward.store.lineage_for_route(RouteId::from_value(1));
  const auto second = backward.store.lineage_for_route(RouteId::from_value(1));
  RP_REQUIRE_HAS_VALUE(first);
  RP_REQUIRE_HAS_VALUE(second);
  RP_EXPECT_EQ(first.value().id, second.value().id);
}

// ---------------------------------------------------------------------------
// Races
// ---------------------------------------------------------------------------

RP_TEST(contract_store, no_publication_commits_after_the_fence_of_its_boot) {
  Fixture fixture;
  RP_REQUIRE_HAS_VALUE(fixture.publish_root(1, "race/fence"));
  // A long lineage keeps readers busy, so that a publication waits for its turn after its
  // authority has been checked.
  for (std::uint64_t generation = 2; generation <= 300; ++generation) {
    RP_REQUIRE_HAS_VALUE(
        fixture.publish_successor(1, "race/fence", generation, ReasonCode::RouteReplaced));
  }
  const RouteLineageId lineage = view_of(fixture, 1, "race/fence").id;
  std::atomic<bool> stop{false};
  std::atomic<int> reading{0};
  std::vector<std::thread> readers;
  for (int reader = 0; reader < 4; ++reader) {
    readers.emplace_back([&fixture, &stop, &reading, lineage] {
      static_cast<void>(fixture.store.snapshot(lineage));
      reading.fetch_add(1);
      while (!stop.load()) {
        static_cast<void>(fixture.store.snapshot(lineage));
      }
    });
  }
  while (reading.load() < 4) {
    std::this_thread::yield();
  }
  int late = 0;
  int refused = 0;
  std::uint64_t generation = 300;
  for (std::uint64_t round = 0; round < 200; ++round) {
    const PublisherId worker = PublisherId::from_value(2);
    const WorkerBootId boot = WorkerBootId::from_value(100 + round);
    if (!fixture.store
             .register_publisher(PublisherIdentity{worker, boot, fixture.epoch}, AuthorityScope::fabric())
             .has_value()) {
      ++refused;
      break;
    }
    const auto before = fixture.store.lineage(lineage);
    PublishRouteRequest request =
        fixture.route_request(1, "race/fence", generation + 1, ReasonCode::RouteReplaced);
    request.authority = fixture.other_context(worker, boot, fixture.epoch);
    request.edges = {edge_to(EdgeType::Supersedes, before.value().current_node)};
    const AuthorityContext administrator = fixture.context();
    std::atomic<bool> started{false};
    std::thread publisher([&fixture, &request, &started] {
      started.store(true);
      static_cast<void>(fixture.store.publish_route(request));
    });
    while (!started.load()) {
      std::this_thread::yield();
    }
    for (std::uint64_t spin = 0; spin < round % 20; ++spin) {
      std::this_thread::yield();
    }
    static_cast<void>(fixture.store.fence_publisher(worker, boot, administrator));
    // Every commit advances the store generation, which is read without waiting for the lineage.
    const auto fenced = fixture.store.watermarks();
    publisher.join();
    const auto after = fixture.store.watermarks();
    if (after.value().store_generation != fenced.value().store_generation) {
      ++late;
    }
    generation = fixture.store.lineage(lineage).value().current_route_generation.value();
  }
  stop.store(true);
  for (std::thread& reader : readers) {
    reader.join();
  }
  RP_EXPECT_EQ(refused, 0);
  RP_EXPECT_EQ(late, 0);
}

RP_TEST(contract_store, only_one_publication_wins_an_expected_store_generation) {
  // Lineages commit side by side, but an expected store generation admits a single one.
  constexpr int kWorkers = 8;
  int wrong = 0;
  for (int round = 0; round < 150; ++round) {
    Fixture fixture;
    RP_REQUIRE_HAS_VALUE(fixture.publish_root(1, "race/expected"));
    const auto marks = fixture.store.watermarks();
    RP_REQUIRE_HAS_VALUE(marks);
    std::vector<PublishRouteRequest> requests;
    for (int worker = 0; worker < kWorkers; ++worker) {
      const std::uint64_t route = 10 + static_cast<std::uint64_t>(worker);
      PublishRouteRequest request =
          fixture.route_request(route, "race/expected-" + std::to_string(worker), 1, ReasonCode::InitialRoute);
      request.root_reason = RootReason::InitialPublication;
      request.authority.expected_provenance_generation = marks.value().store_generation;
      requests.push_back(std::move(request));
    }
    std::atomic<int> ready{0};
    std::atomic<int> committed{0};
    std::vector<std::thread> workers;
    for (const PublishRouteRequest& request : requests) {
      workers.emplace_back([&fixture, &ready, &committed, &request] {
        ready.fetch_add(1);
        while (ready.load() < kWorkers) {
          std::this_thread::yield();
        }
        if (fixture.store.publish_route(request).outcome() == Outcome::Created) {
          committed.fetch_add(1);
        }
      });
    }
    for (std::thread& worker : workers) {
      worker.join();
    }
    if (committed.load() != 1) {
      ++wrong;
    }
  }
  RP_EXPECT_EQ(wrong, 0);
}
