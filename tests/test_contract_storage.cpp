// Route Provenance - contract suite for the store file, the shared codec and the wire payloads.
#include <atomic>
#include <functional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "harness.hpp"
#include "route_provenance/persistence.hpp"
#include "route_provenance/wire.hpp"
#include "support.hpp"

using namespace rp_test;
using namespace route_provenance;

namespace {

[[nodiscard]] std::string store_path(const std::string& label) {
  return make_temp_dir(label, scratch_dir()) + "/store.rpstore";
}

[[nodiscard]] ByteSpan span_of(const ByteVector& bytes) { return ByteSpan(bytes.data(), bytes.size()); }

[[nodiscard]] EvidenceVector evidence_of(std::vector<EvidenceEntry> entries) {
  const Result<EvidenceVector> created = EvidenceVector::create(std::move(entries), Limits::defaults());
  RP_REQUIRE_HAS_VALUE(created);
  return created.value();
}

[[nodiscard]] PublicationPayload publication_payload(Fixture& fixture) {
  const PublishRouteRequest request =
      fixture.route_request(501, "route/wire", 2, ReasonCode::RouteReplaced);
  PublicationPayload payload;
  payload.key = request.key;
  payload.route_generation = request.route_generation;
  payload.route_state_digest = request.route_state_digest;
  payload.reason = request.reason;
  payload.source = request.source;
  payload.authority = request.authority;
  payload.evidence = evidence_of({{EvidenceField::TopologyGeneration, 5}});
  EdgeSpec edge;
  edge.type = EdgeType::Supersedes;
  edge.target = ProvenanceNodeId::from_value(77);
  edge.reason = ReasonCode::RouteReplaced;
  edge.source = SourceClass::RouteFabric;
  edge.evidence = evidence_of({{EvidenceField::TopologyGeneration, 9}, {EvidenceField::PortGeneration, 4}});
  payload.edges.push_back(edge);
  return payload;
}

[[nodiscard]] FieldBag bag_of(const ByteVector& encoded) {
  const Result<FieldBag> bag = FieldBag::decode(span_of(encoded), Limits::defaults());
  RP_REQUIRE_HAS_VALUE(bag);
  return bag.value();
}

[[nodiscard]] FieldBag publication_bag(Fixture& fixture) {
  ByteVector encoded;
  RP_REQUIRE_TRUE(encode_publication(publication_payload(fixture), encoded, Limits::defaults()).is_ok());
  return bag_of(encoded);
}

[[nodiscard]] FieldBag administrative_bag(Fixture& fixture) {
  AdministrativePayload payload;
  payload.key = fixture.key(501, "route/wire");
  payload.target = ProvenanceNodeId::from_value(77);
  payload.authority = fixture.context();
  ByteVector encoded;
  RP_REQUIRE_TRUE(encode_administrative(payload, encoded, Limits::defaults()).is_ok());
  return bag_of(encoded);
}

/// A copy of the bag without one field.
[[nodiscard]] FieldBag without(const FieldBag& bag, std::uint16_t dropped) {
  FieldBag out;
  for (const std::uint16_t field : bag.field_ids()) {
    if (field != dropped) {
      const ByteVector value = bag.bytes(field).value_or(ByteVector{});
      out.set_bytes(field, span_of(value));
    }
  }
  return out;
}

/// Encodes a changed image and reports what the decoder says about it.
[[nodiscard]] Outcome outcome_of(const StoreImage& image, const Limits& limits) {
  ByteVector encoded;
  RP_REQUIRE_TRUE(encode_store_image(image, encoded, Limits::defaults()).is_ok());
  return decode_store_image(span_of(encoded), limits).outcome();
}

}  // namespace

RP_TEST(contract_storage, evidence_of_a_derivation_edge_reaches_the_coordinator) {
  Fixture fixture;
  const PublicationPayload payload = publication_payload(fixture);
  ByteVector encoded;
  RP_REQUIRE_TRUE(encode_publication(payload, encoded, Limits::defaults()).is_ok());
  const auto decoded = decode_publication(span_of(encoded), Limits::defaults());
  RP_REQUIRE_HAS_VALUE(decoded);
  RP_REQUIRE_EQ(decoded.value().edges.size(), 1U);
  RP_EXPECT_EQ(decoded.value().edges.front().evidence.size(), 2U);
  RP_EXPECT_TRUE(decoded.value().edges.front().evidence == payload.edges.front().evidence);
}

RP_TEST(contract_storage, fields_of_a_wrong_length_are_refused) {
  Fixture fixture;
  const Limits limits = Limits::defaults();
  const auto publication = [&limits](const FieldBag& bag) {
    return decode_publication(span_of(bag.encode()), limits).outcome();
  };
  const FieldBag good = publication_bag(fixture);
  RP_EXPECT_EQ(publication(good), Outcome::Ok);
  // An evidence generation that cannot be read is not an absent one.
  FieldBag evidence;
  evidence.set_u32(static_cast<std::uint16_t>(EvidenceField::TopologyGeneration), 5);
  FieldBag bad = good;
  bad.set_nested(16, evidence);
  RP_EXPECT_EQ(publication(bad), Outcome::ProtocolFailure);
  // Neither is an expected lineage generation: the commit would lose its condition.
  bad = good;
  bad.set_u32(14, 3);
  RP_EXPECT_EQ(publication(bad), Outcome::ProtocolFailure);

  const auto administrative = [&limits](const FieldBag& bag) {
    return decode_administrative(span_of(bag.encode()), limits).outcome();
  };
  const FieldBag action = administrative_bag(fixture);
  RP_EXPECT_EQ(administrative(action), Outcome::Ok);
  bad = action;
  bad.set_u8(7, 2);
  RP_EXPECT_EQ(administrative(bad), Outcome::ProtocolFailure);

  // A bound that cannot be read must not become the widest one.
  QueryPayload query;
  query.bounds.max_results = 3;
  ByteVector encoded;
  RP_REQUIRE_TRUE(encode_query(query, encoded, limits).is_ok());
  bad = bag_of(encoded);
  bad.set_u16(5, 3);
  RP_EXPECT_EQ(decode_query(span_of(bad.encode()), limits).outcome(), Outcome::ProtocolFailure);
}

RP_TEST(contract_storage, content_a_message_does_not_have_is_refused) {
  Fixture fixture;
  const Limits limits = Limits::defaults();
  // Derivation edges inside an administrative action.
  FieldBag bad = administrative_bag(fixture);
  bad.set_u32(100, 1);
  RP_EXPECT_EQ(decode_administrative(span_of(bad.encode()), limits).outcome(), Outcome::ProtocolFailure);
  // More edges than the publication counts.
  bad = publication_bag(fixture);
  bad.set_u16(106, static_cast<std::uint16_t>(EdgeType::Supersedes));
  RP_EXPECT_EQ(decode_publication(span_of(bad.encode()), limits).outcome(), Outcome::ProtocolFailure);
  // A binding whose presence bit is not set, and a presence bit without its binding.
  bad = publication_bag(fixture);
  bad.set_u64(21, 12);
  RP_EXPECT_EQ(decode_publication(span_of(bad.encode()), limits).outcome(), Outcome::ProtocolFailure);
  bad = publication_bag(fixture);
  bad.set_u32(20, 0x40U);
  RP_EXPECT_EQ(decode_publication(span_of(bad.encode()), limits).outcome(), Outcome::ProtocolFailure);
  // A session role that does not exist.
  RegistrationPayload registration;
  registration.role = 7;
  registration.identity = PublisherIdentity{fixture.publisher, fixture.boot, fixture.epoch};
  registration.scope = AuthorityScope::fabric();
  ByteVector encoded;
  RP_REQUIRE_TRUE(encode_registration(registration, encoded, limits).is_ok());
  RP_EXPECT_EQ(decode_registration(span_of(encoded), limits).outcome(), Outcome::ProtocolFailure);
  // Fields out of order: the same content must not have two encodings.
  FieldBag low;
  low.set_u64(1, 1);
  FieldBag high;
  high.set_u64(2, 2);
  ByteVector unordered = high.encode();
  unordered.insert(unordered.end(), low.encode().begin(), low.encode().end());
  RP_EXPECT_EQ(FieldBag::decode(span_of(unordered), limits).outcome(), Outcome::ProtocolFailure);
}

RP_TEST(contract_storage, incomplete_answers_are_refused) {
  Fixture fixture;
  const Limits limits = Limits::defaults();
  const auto published = fixture.publish_root(511, "route/answers");
  RP_REQUIRE_HAS_VALUE(published);
  const auto view = fixture.store.lineage(published.value().lineage);
  RP_REQUIRE_HAS_VALUE(view);
  FieldBag lineage;
  encode_lineage_body(view.value(), lineage);
  RP_EXPECT_EQ(decode_lineage_body(lineage, limits).outcome(), Outcome::Ok);
  // Without its current record the answer would read as a lineage that has none.
  RP_EXPECT_EQ(decode_lineage_body(without(lineage, 6), limits).outcome(), Outcome::ProtocolFailure);
  FieldBag publication;
  encode_publication_body(published.value(), publication);
  RP_EXPECT_EQ(decode_publication_body(publication, limits).outcome(), Outcome::Ok);
  RP_EXPECT_EQ(decode_publication_body(without(publication, 3), limits).outcome(), Outcome::ProtocolFailure);
  const auto marks = fixture.store.watermarks();
  RP_REQUIRE_HAS_VALUE(marks);
  FieldBag watermarks;
  encode_watermarks_body(marks.value(), watermarks);
  RP_EXPECT_EQ(decode_watermarks_body(watermarks).outcome(), Outcome::Ok);
  RP_EXPECT_EQ(decode_watermarks_body(without(watermarks, 6)).outcome(), Outcome::ProtocolFailure);
  const auto snapshot = fixture.store.snapshot(published.value().lineage);
  RP_REQUIRE_HAS_VALUE(snapshot);
  FieldBag records;
  encode_snapshot_body(snapshot.value(), records);
  RP_EXPECT_EQ(decode_snapshot_body(records, limits).outcome(), Outcome::Ok);
  // A snapshot that lost its truncation mark would pass as complete.
  RP_EXPECT_EQ(decode_snapshot_body(without(records, 13), limits).outcome(), Outcome::ProtocolFailure);
}

RP_TEST(contract_storage, two_lineages_of_one_route_survive_a_restart) {
  const std::string path = store_path("two-keys");
  Fixture fixture;
  const auto first = fixture.publish_root(521, "tenant-a/route");
  const auto second = fixture.publish_root(521, "tenant-b/route");
  RP_REQUIRE_HAS_VALUE(first);
  RP_REQUIRE_HAS_VALUE(second);
  RP_REQUIRE_TRUE(fixture.store.save(path).is_ok());
  ProvenanceStore restored;
  RP_EXPECT_EQ(restored.load(path).outcome(), Outcome::Updated);
  RP_EXPECT_TRUE(restored.lineage(first.value().lineage).has_value());
  RP_EXPECT_TRUE(restored.lineage(second.value().lineage).has_value());
}

RP_TEST(contract_storage, a_fenced_boot_stays_fenced_after_a_restart) {
  const std::string path = store_path("fences");
  Fixture fixture;
  const PublisherId worker = PublisherId::from_value(40);
  const auto identity = [&](std::uint64_t boot, std::uint64_t epoch) {
    return PublisherIdentity{worker, WorkerBootId::from_value(boot), CoordinatorEpoch::from_value(epoch)};
  };
  // Boot 401 is fenced explicitly, boot 402 by the registration of its successor.
  RP_REQUIRE_HAS_VALUE(fixture.store.register_publisher(identity(401, 1), AuthorityScope::fabric()));
  RP_REQUIRE_TRUE(!outcome_is_rejection(
      fixture.store.fence_publisher(worker, WorkerBootId::from_value(401), fixture.context()).outcome()));
  RP_REQUIRE_HAS_VALUE(fixture.store.register_publisher(identity(402, 1), AuthorityScope::fabric()));
  RP_REQUIRE_HAS_VALUE(fixture.store.register_publisher(identity(403, 1), AuthorityScope::fabric()));
  RP_REQUIRE_TRUE(fixture.store.save(path).is_ok());
  ProvenanceStore restored;
  RP_REQUIRE_EQ(restored.load(path).outcome(), Outcome::Updated);
  RP_EXPECT_EQ(restored.register_publisher(identity(401, 2), AuthorityScope::fabric()).outcome(),
               Outcome::StaleWorker);
  RP_EXPECT_EQ(restored.register_publisher(identity(402, 2), AuthorityScope::fabric()).outcome(),
               Outcome::StaleWorker);
  RP_EXPECT_EQ(restored.register_publisher(identity(404, 2), AuthorityScope::fabric()).outcome(),
               Outcome::Ok);
  // The fence also outlives the next save.
  RP_REQUIRE_TRUE(restored.save(path).is_ok());
  ProvenanceStore again;
  RP_REQUIRE_EQ(again.load(path).outcome(), Outcome::Updated);
  RP_EXPECT_EQ(again.register_publisher(identity(401, 3), AuthorityScope::fabric()).outcome(),
               Outcome::StaleWorker);
}

RP_TEST(contract_storage, a_recovered_record_becomes_current_by_revalidation) {
  const std::string path = store_path("revalidated");
  Fixture fixture;
  const auto root = fixture.publish_root(525, "route/recovered");
  RP_REQUIRE_HAS_VALUE(root);
  // The session that published the record ends before the store is saved.
  RP_REQUIRE_HAS_VALUE(fixture.store.register_publisher(
      PublisherIdentity{fixture.publisher, WorkerBootId::from_value(2), fixture.epoch},
      AuthorityScope::fabric()));
  RP_REQUIRE_TRUE(fixture.store.save(path).is_ok());

  ProvenanceStore restored;
  RP_REQUIRE_EQ(restored.load(path).outcome(), Outcome::Updated);
  const auto currentness = [&restored, &root] {
    const auto record = restored.node(root.value().node);
    RP_REQUIRE_HAS_VALUE(record);
    return record.value().currentness;
  };
  // The restarted coordinator continues in a new epoch.
  fixture.boot = WorkerBootId::from_value(3);
  fixture.epoch = CoordinatorEpoch::from_value(2);
  RP_REQUIRE_HAS_VALUE(restored.register_publisher(
      PublisherIdentity{fixture.publisher, fixture.boot, fixture.epoch}, AuthorityScope::fabric()));
  RP_EXPECT_EQ(currentness(), Currentness::RevalidationRequired);
  RP_REQUIRE_HAS_VALUE(restored.revalidate(fixture.administrative(
      525, "route/recovered", root.value().node, ReasonCode::RecoveryRevalidation)));
  RP_EXPECT_EQ(currentness(), Currentness::Current);
  // The revalidation counts for its own epoch only.
  RP_REQUIRE_TRUE(!outcome_is_rejection(
      restored.advance_epoch(CoordinatorEpoch::from_value(3), fixture.context()).outcome()));
  RP_EXPECT_EQ(currentness(), Currentness::StaleEpoch);
}

RP_TEST(contract_storage, fenced_boots_leave_room_for_live_publishers) {
  const std::string path = store_path("fence-room");
  Limits limits = Limits::defaults();
  limits.max_publishers = 2;
  Fixture fixture(limits);
  for (std::uint64_t boot = 1; boot <= 6; ++boot) {
    const auto registered = fixture.store.register_publisher(
        PublisherIdentity{PublisherId::from_value(40), WorkerBootId::from_value(400 + boot), fixture.epoch},
        AuthorityScope::fabric());
    RP_REQUIRE_HAS_VALUE(registered);
    RP_REQUIRE_TRUE(!outcome_is_rejection(
        fixture.store
            .fence_publisher(PublisherId::from_value(40), WorkerBootId::from_value(400 + boot),
                             fixture.context())
            .outcome()));
  }
  RP_REQUIRE_TRUE(fixture.store.save(path).is_ok());
  ProvenanceStore restored(limits);
  RP_REQUIRE_EQ(restored.load(path).outcome(), Outcome::Updated);
  RP_EXPECT_EQ(restored
                   .register_publisher(PublisherIdentity{PublisherId::from_value(40),
                                                         WorkerBootId::from_value(499), fixture.epoch},
                                       AuthorityScope::fabric())
                   .outcome(),
               Outcome::Ok);
}

RP_TEST(contract_storage, a_second_load_can_advance_the_epoch_again) {
  const std::string path = store_path("second-load");
  Fixture fixture;
  RP_REQUIRE_HAS_VALUE(fixture.publish_root(531, "route/epoch"));
  RP_REQUIRE_TRUE(fixture.store.save(path).is_ok());
  ProvenanceStore restored;
  for (int round = 0; round < 2; ++round) {
    RP_REQUIRE_EQ(restored.load(path).outcome(), Outcome::Updated);
    RP_EXPECT_EQ(restored
                     .register_publisher(PublisherIdentity{fixture.publisher, fixture.boot,
                                                           CoordinatorEpoch::from_value(2)},
                                         AuthorityScope::fabric())
                     .outcome(),
                 Outcome::Ok);
  }
}

RP_TEST(contract_storage, the_correction_answers_for_its_generation_after_a_restart) {
  const std::string path = store_path("corrected");
  Fixture fixture;
  std::vector<ProvenanceNodeId> replacements;
  for (std::uint64_t route = 0; route < 24; ++route) {
    const std::string name = "route/corrected-" + std::to_string(route);
    const auto root = fixture.publish_root(540 + route, name);
    RP_REQUIRE_HAS_VALUE(root);
    CorrectionRequest request;
    request.key = fixture.key(540 + route, name);
    request.target = root.value().node;
    request.route_state_digest = Digest::hash("corrected:" + std::to_string(route));
    request.source = SourceClass::Administrative;
    request.authority = fixture.context();
    const auto corrected = fixture.store.correct(request);
    RP_REQUIRE_HAS_VALUE(corrected);
    replacements.push_back(corrected.value().node);
  }
  RP_REQUIRE_TRUE(fixture.store.save(path).is_ok());
  ProvenanceStore restored;
  RP_REQUIRE_EQ(restored.load(path).outcome(), Outcome::Updated);
  for (std::uint64_t route = 0; route < 24; ++route) {
    const auto found =
        restored.route_node(RouteId::from_value(540 + route), RouteGeneration::from_value(1));
    RP_REQUIRE_HAS_VALUE(found);
    RP_EXPECT_EQ(found.value().id, replacements[static_cast<std::size_t>(route)]);
  }
}

RP_TEST(contract_storage, a_compacted_generation_is_found_after_a_restart) {
  const std::string path = store_path("compacted");
  Fixture fixture;
  const auto root = fixture.publish_root(571, "route/compacted");
  RP_REQUIRE_HAS_VALUE(root);
  for (std::uint64_t generation = 2; generation <= 6; ++generation) {
    RP_REQUIRE_HAS_VALUE(
        fixture.publish_successor(571, "route/compacted", generation, ReasonCode::RouteReplaced));
  }
  CompactOptions options;
  options.retain_explanation_depth = 1;
  const auto compacted = fixture.store.compact(root.value().lineage, fixture.context(), options);
  RP_REQUIRE_HAS_VALUE(compacted);
  RP_REQUIRE_TRUE(compacted.value().compacted > 0);
  const auto live = fixture.store.route_node(RouteId::from_value(571), RouteGeneration::from_value(1));
  RP_REQUIRE_HAS_VALUE(live);
  RP_REQUIRE_EQ(live.value().kind, NodeKind::CompactedSummary);
  RP_REQUIRE_TRUE(fixture.store.save(path).is_ok());
  ProvenanceStore restored;
  RP_REQUIRE_EQ(restored.load(path).outcome(), Outcome::Updated);
  const auto found = restored.route_node(RouteId::from_value(571), RouteGeneration::from_value(1));
  RP_REQUIRE_HAS_VALUE(found);
  RP_EXPECT_EQ(found.value().id, root.value().node);
}

RP_TEST(contract_storage, whatever_is_accepted_can_be_saved) {
  {
    const std::string path = store_path("record-bound");
    Limits limits = Limits::defaults();
    limits.max_persistence_record_bytes = 6000;
    Fixture fixture(limits);
    RP_REQUIRE_HAS_VALUE(fixture.publish_root(581, "route/large"));
    Outcome last = Outcome::Created;
    std::uint64_t generation = 2;
    for (; generation <= 60 && outcome_is_commit(last); ++generation) {
      last = fixture.publish_successor(581, "route/large", generation, ReasonCode::RouteReplaced).outcome();
    }
    RP_EXPECT_EQ(last, Outcome::ResourceLimit);
    RP_EXPECT_GT(generation, 10U);
    RP_EXPECT_EQ(fixture.store.save(path).outcome(), Outcome::Ok);
    ProvenanceStore restored(limits);
    RP_EXPECT_EQ(restored.load(path).outcome(), Outcome::Updated);
  }
  {
    const std::string path = store_path("node-bound");
    Limits limits = Limits::defaults();
    limits.max_nodes_per_lineage = 4;
    limits.max_history_nodes_per_lineage = 4;
    limits.max_persistence_nodes = 4;
    Fixture fixture(limits);
    std::uint64_t accepted = 0;
    for (std::uint64_t route = 0; route < 6; ++route) {
      const auto published = fixture.publish_root(590 + route, "route/count-" + std::to_string(route));
      accepted += published.has_value() ? 1U : 0U;
    }
    RP_EXPECT_EQ(accepted, 4ULL);
    RP_EXPECT_EQ(fixture.store.save(path).outcome(), Outcome::Ok);
  }
}

RP_TEST(contract_storage, a_store_whose_parts_disagree_is_refused) {
  Fixture fixture;
  const auto root = fixture.publish_root(611, "route/parts");
  RP_REQUIRE_HAS_VALUE(root);
  for (std::uint64_t generation = 2; generation <= 4; ++generation) {
    RP_REQUIRE_HAS_VALUE(
        fixture.publish_successor(611, "route/parts", generation, ReasonCode::RouteReplaced));
  }
  CompactOptions options;
  options.retain_explanation_depth = 1;
  RP_REQUIRE_HAS_VALUE(fixture.store.compact(root.value().lineage, fixture.context(), options));
  const auto exported = fixture.store.export_image();
  RP_REQUIRE_HAS_VALUE(exported);
  const Limits limits = Limits::defaults();
  RP_REQUIRE_EQ(outcome_of(exported.value(), limits), Outcome::Ok);
  const auto changed = [&](const std::function<void(StoredLineage&)>& change) {
    StoreImage image = exported.value();
    change(image.lineages.front());
    return outcome_of(image, limits);
  };
  RP_EXPECT_EQ(changed([](StoredLineage& stored) { stored.state.key.semantic_key = "route/other"; }),
               Outcome::StoreCorrupt);
  RP_EXPECT_EQ(changed([](StoredLineage& stored) {
                 stored.state.current_route_generation = RouteGeneration::from_value(9);
               }),
               Outcome::StoreCorrupt);
  RP_EXPECT_EQ(changed([](StoredLineage& stored) {
                 const StoredAttempt repeated = stored.attempts.front();
                 stored.attempts.push_back(repeated);
               }),
               Outcome::StoreCorrupt);
  RP_EXPECT_EQ(changed([](StoredLineage& stored) {
                 stored.attempts.front().node = ProvenanceNodeId::from_value(4242);
               }),
               Outcome::StoreCorrupt);
  RP_EXPECT_EQ(changed([](StoredLineage& stored) {
                 stored.nodes.front().corrected_by = ProvenanceNodeId::from_value(4242);
               }),
               Outcome::StoreCorrupt);
  RP_EXPECT_EQ(changed([](StoredLineage& stored) {
                 for (ProvenanceNode& node : stored.nodes) {
                   if (node.kind == NodeKind::CompactedSummary) {
                     node.compacted_digest = Digest::hash("another record");
                   }
                 }
               }),
               Outcome::StoreCorrupt);
}

RP_TEST(contract_storage, an_intact_store_above_the_bounds_is_not_called_corrupt) {
  Fixture fixture;
  RP_REQUIRE_HAS_VALUE(fixture.publish_root(621, "route/first"));
  RP_REQUIRE_HAS_VALUE(fixture.publish_root(622, "route/second"));
  const auto exported = fixture.store.export_image();
  RP_REQUIRE_HAS_VALUE(exported);
  Limits limits = Limits::defaults();
  limits.max_lineages = 1;
  RP_EXPECT_EQ(outcome_of(exported.value(), limits), Outcome::ResourceLimit);
  limits = Limits::defaults();
  limits.max_semantic_key_bytes = 4;
  RP_EXPECT_EQ(outcome_of(exported.value(), limits), Outcome::ResourceLimit);
}

RP_TEST(contract_storage, a_store_loads_whatever_the_order_of_its_records) {
  const std::string path = store_path("order");
  Limits limits = Limits::defaults();
  limits.max_visited_nodes = 5;
  limits.max_query_results = 5;
  limits.max_explanation_nodes = 5;
  Fixture fixture(limits);
  for (std::uint64_t route = 640; route < 652; ++route) {
    const std::string name = "route/order-" + std::to_string(route);
    const auto root = fixture.publish_root(route, name);
    RP_REQUIRE_HAS_VALUE(root);
    for (std::uint64_t generation = 2; generation <= 5; ++generation) {
      RP_REQUIRE_HAS_VALUE(fixture.publish_successor(route, name, generation, ReasonCode::RouteReplaced));
    }
    // A chain of declarations is linked below the root afterwards, last link first.
    std::vector<ProvenanceNodeId> declared;
    for (std::uint64_t step = 1; step <= 4; ++step) {
      DeclarationRequest request = fixture.declaration(route, name, NodeKind::PolicyDecision);
      request.bindings.policy = PolicyBinding{PolicyGeneration::from_value(step)};
      const auto declaration = fixture.store.declare(request);
      RP_REQUIRE_HAS_VALUE(declaration);
      declared.push_back(declaration.value().node);
    }
    const auto link = [&](ProvenanceNodeId from, ProvenanceNodeId to) {
      LinkDerivationRequest request;
      request.key = fixture.key(route, name);
      request.type = EdgeType::AuthorizedBy;
      request.from = from;
      request.to = to;
      request.authority = fixture.context();
      const auto linked = fixture.store.link_derivation(request);
      RP_REQUIRE_HAS_VALUE(linked);
    };
    link(declared[2], declared[3]);
    link(declared[1], declared[2]);
    link(declared[0], declared[1]);
    link(root.value().node, declared[0]);
  }
  RP_REQUIRE_TRUE(fixture.store.save(path).is_ok());
  ProvenanceStore restored(limits);
  RP_EXPECT_EQ(restored.load(path).outcome(), Outcome::Updated);
}

RP_TEST(contract_storage, a_name_outside_utf8_does_not_end_the_program) {
  // The byte 0xE9 is a letter in the usual Windows code pages and not valid UTF-8 on its own.
  const std::string path = make_temp_dir("name", scratch_dir()) + "/caf\xE9.rpstore";
  Fixture fixture;
  RP_REQUIRE_HAS_VALUE(fixture.publish_root(661, "route/name"));
  const Status saved = fixture.store.save(path);
  RP_EXPECT_TRUE(saved.outcome() == Outcome::Ok || saved.outcome() == Outcome::IoFailure);
  if (saved.is_ok()) {
    ProvenanceStore restored;
    RP_EXPECT_EQ(restored.load(path).outcome(), Outcome::Updated);
  }
}

RP_TEST(contract_storage, a_reader_always_finds_a_whole_store) {
  const std::string path = store_path("replaced");
  Fixture small;
  RP_REQUIRE_HAS_VALUE(small.publish_root(671, "route/small"));
  Fixture large;
  for (std::uint64_t route = 0; route < 200; ++route) {
    RP_REQUIRE_HAS_VALUE(large.publish_root(700 + route, "route/large-" + std::to_string(route)));
  }
  RP_REQUIRE_TRUE(small.store.save(path).is_ok());
  std::atomic<bool> reading{false};
  std::atomic<bool> done{false};
  std::atomic<int> failed_saves{0};
  std::thread writer([&] {
    while (!reading.load()) {
      std::this_thread::yield();
    }
    for (int round = 0; round < 150; ++round) {
      const Fixture& source = (round % 2) == 0 ? large : small;
      if (!source.store.save(path).is_ok()) {
        failed_saves.fetch_add(1);
      }
    }
    done.store(true);
  });
  int refused = 0;
  std::string first;
  while (!done.load()) {
    const auto image = read_store_image(path, Limits::defaults());
    reading.store(true);
    if (!image.has_value()) {
      first = refused == 0 ? image.detail() : first;
      ++refused;
    }
    std::this_thread::yield();
  }
  writer.join();
  RP_EXPECT_STREQ(first, "");
  RP_EXPECT_EQ(refused, 0);
  RP_EXPECT_EQ(failed_saves.load(), 0);
}
