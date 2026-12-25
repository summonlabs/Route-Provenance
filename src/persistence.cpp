// Route Provenance - persistence encoding, decoding and atomic replacement.
#include <cstdio>
#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <io.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <map>
#include <set>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include "codec.hpp"
#include "route_provenance/persistence.hpp"
#include "route_provenance/version.hpp"
#include "store_internal.hpp"

namespace route_provenance {

using codec::is_known;
using codec::read_attempt;
using codec::read_authority;
using codec::read_bindings;
using codec::read_edge;
using codec::read_evidence;
using codec::read_node;
using codec::Reader;
using codec::write_attempt;
using codec::write_authority;
using codec::write_bindings;
using codec::write_edge;
using codec::write_evidence;
using codec::write_node;
using codec::Writer;

namespace {

constexpr char kMagic[8] = {'R', 'P', 'S', 'T', 'O', 'R', 'E', '1'};
constexpr std::uint32_t kHeaderSize = 128;
constexpr std::size_t kTrailerSize = Digest::kSize;
/// Header flag: a list of fenced boots follows the lineages. Images without fences do not
/// carry it, so their encoding is the one earlier builds wrote.
constexpr std::uint32_t kFlagFences = 1U << 0U;
constexpr std::size_t kFenceBytes = 24;

[[nodiscard]] std::string sidecar_path(const std::string& path) {
  return path + ".tmp";
}

/// Builds a filesystem path from a UTF-8 string. A name that is not valid UTF-8 comes from the
/// command line of a process with an ANSI code page and is taken in that encoding.
[[nodiscard]] std::filesystem::path to_path(const std::string& name) {
#if defined(_WIN32)
  try {
    const std::u8string wide(reinterpret_cast<const char8_t*>(name.data()), name.size());
    return std::filesystem::path(wide);
  } catch (const std::system_error&) {
    try {
      return std::filesystem::path(name);
    } catch (const std::system_error&) {
      return std::filesystem::path{};
    }
  }
#else
  return std::filesystem::path(name);
#endif
}

/// Opens a store file for reading. On Windows a file that is being replaced or scanned cannot
/// be opened for a moment, so the attempt is repeated for a bounded time (about 2 s).
[[nodiscard]] std::FILE* open_for_reading(const std::filesystem::path& path) {
#if defined(_WIN32)
  for (int attempt = 0;; ++attempt) {
    std::FILE* file = nullptr;
    const errno_t code = _wfopen_s(&file, path.c_str(), L"rb");
    if (code == 0) {
      return file;
    }
    if (code != EACCES || attempt >= 100) {
      return nullptr;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
#else
  return std::fopen(path.c_str(), "rb");
#endif
}

/// Size of an open file, or -1. Leaves the position at the start.
[[nodiscard]] std::int64_t open_file_size(std::FILE* file) {
#if defined(_WIN32)
  const bool at_end = _fseeki64(file, 0, SEEK_END) == 0;
  const std::int64_t size = at_end ? static_cast<std::int64_t>(_ftelli64(file)) : -1;
#else
  const bool at_end = fseeko(file, 0, SEEK_END) == 0;
  const std::int64_t size = at_end ? static_cast<std::int64_t>(ftello(file)) : -1;
#endif
  std::rewind(file);
  return size;
}

#if !defined(_WIN32)
/// Makes a rename durable: the directory entry reaches the device only with its directory.
[[nodiscard]] Status sync_directory(const std::filesystem::path& destination) {
  std::filesystem::path directory = destination.parent_path();
  if (directory.empty()) {
    directory = ".";
  }
  const int handle = ::open(directory.c_str(), O_RDONLY);
  if (handle < 0) {
    return Status::failure(Outcome::IoFailure, "cannot open the store directory to flush it");
  }
  const bool flushed = ::fsync(handle) == 0 || errno == EINVAL;
  static_cast<void>(::close(handle));
  if (!flushed) {
    return Status::failure(Outcome::IoFailure, "cannot flush the store directory");
  }
  return Status::ok();
}
#endif

/// An intact store that exceeds the configured bounds is not a corrupt one.
[[nodiscard]] Outcome rejection_of(const Status& status) noexcept {
  return status.outcome() == Outcome::ResourceLimit ? Outcome::ResourceLimit : Outcome::StoreCorrupt;
}

/// Bounds for rebuilding a stored graph. The records arrive in identity order, not in the order
/// of publication, so the traversal budget of the cycle check has to cover a whole lineage.
[[nodiscard]] Limits rebuild_limits(const Limits& limits) noexcept {
  Limits out = limits;
  out.max_visited_nodes = std::max(limits.max_visited_nodes, limits.max_nodes_per_lineage);
  return out;
}

// Encoded sizes; they mirror write_node, write_edge and write_attempt.
constexpr std::size_t kAuthorityBytes = 58;
[[nodiscard]] std::size_t evidence_bytes(const EvidenceVector& evidence) noexcept {
  return 2 + 10 * evidence.size();
}
[[nodiscard]] std::size_t node_bytes(const ProvenanceNode& node) noexcept {
  const Bindings& bindings = node.bindings;
  return 129 + evidence_bytes(node.evidence) + kAuthorityBytes + 4 +
         (bindings.path.has_value() ? 48U : 0U) + (bindings.planner.has_value() ? 60U : 0U) +
         (bindings.ecmp.has_value() ? 24U : 0U) + (bindings.weighted.has_value() ? 24U : 0U) +
         (bindings.adaptation.has_value() ? 64U : 0U) + (bindings.convergence.has_value() ? 56U : 0U) +
         (bindings.policy.has_value() ? 8U : 0U);
}
[[nodiscard]] std::size_t edge_bytes(const ProvenanceEdge& edge) noexcept {
  return 64 + evidence_bytes(edge.evidence) + kAuthorityBytes;
}
[[nodiscard]] std::size_t attempt_bytes(std::size_t edges) noexcept { return 68 + 8 * edges; }
[[nodiscard]] std::size_t lineage_header_bytes(const LineageState& state) noexcept {
  return 80 + state.key.semantic_key.size();
}
// Upper bounds: a record with every binding and all twelve evidence fields.
constexpr std::size_t kLargestNodeBytes = 129 + 122 + kAuthorityBytes + 288;
constexpr std::size_t kLargestEdgeBytes = 64 + 122 + kAuthorityBytes;

}  // namespace

std::uint64_t StoreImage::node_count() const noexcept {
  std::uint64_t total = 0;
  for (const StoredLineage& lineage : lineages) {
    total += lineage.nodes.size();
  }
  return total;
}

std::uint64_t StoreImage::edge_count() const noexcept {
  std::uint64_t total = 0;
  for (const StoredLineage& lineage : lineages) {
    total += lineage.edges.size();
  }
  return total;
}

Status encode_store_image(const StoreImage& image, ByteVector& out, const Limits& limits) {
  if (image.lineages.size() > limits.max_lineages) {
    return Status::failure(Outcome::ResourceLimit, "image exceeds max_lineages");
  }
  if (image.node_count() > limits.max_persistence_nodes) {
    return Status::failure(Outcome::ResourceLimit, "image exceeds max_persistence_nodes");
  }
  if (image.edge_count() > limits.max_persistence_edges) {
    return Status::failure(Outcome::ResourceLimit, "image exceeds max_persistence_edges");
  }

  Writer body;
  for (const StoredLineage& lineage : image.lineages) {
    const std::size_t lineage_start = body.size();
    body.u64(lineage.state.id.value());
    body.u64(lineage.state.key.route.value());
    body.text(lineage.state.key.semantic_key);
    body.u16(static_cast<std::uint16_t>(lineage.state.lifecycle));
    body.u16(0);
    body.u64(lineage.state.current_route_generation.value());
    body.u64(lineage.state.current_node.value());
    body.u64(lineage.state.lineage_generation.value());
    body.u64(lineage.state.authority_generation.value());
    body.u64(lineage.state.last_publisher_boot.value());
    body.u32(static_cast<std::uint32_t>(lineage.nodes.size()));
    body.u32(static_cast<std::uint32_t>(lineage.edges.size()));
    body.u32(static_cast<std::uint32_t>(lineage.attempts.size()));
    body.u32(0);
    for (const ProvenanceNode& node : lineage.nodes) {
      write_node(body, node);
    }
    for (const ProvenanceEdge& edge : lineage.edges) {
      write_edge(body, edge);
    }
    for (const StoredAttempt& attempt : lineage.attempts) {
      write_attempt(body, attempt);
    }
    const std::size_t record_size = body.size() - lineage_start;
    if (record_size > limits.max_persistence_record_bytes) {
      return Status::failure(Outcome::ResourceLimit, "lineage record exceeds max_persistence_record_bytes");
    }
  }

  if (!image.fences.empty()) {
    body.u32(static_cast<std::uint32_t>(image.fences.size()));
    for (const StoredFence& fence : image.fences) {
      body.u64(fence.publisher.value());
      body.u64(fence.boot.value());
      body.u64(fence.epoch.value());
    }
  }

  if (body.size() > limits.max_store_bytes) {
    return Status::failure(Outcome::ResourceLimit, "image exceeds max_store_bytes");
  }

  Writer writer;
  for (const char ch : kMagic) {
    writer.u8(static_cast<std::uint8_t>(ch));
  }
  writer.u32(kPersistenceFormatVersion);
  writer.u32(kHeaderSize);
  writer.u32(kGraphEncodingVersion);
  writer.u32(kDigestEncodingVersion);
  writer.u32(image.fences.empty() ? 0U : kFlagFences);
  writer.u32(0);
  writer.u64(image.watermarks.store_generation.value());
  writer.u64(image.watermarks.epoch.value());
  writer.u64(image.watermarks.path_authority_generation.value());
  writer.u64(image.watermarks.policy_generation.value());
  writer.u64(image.watermarks.evidence_generation.value());
  writer.u64(image.watermarks.plan_generation.value());
  writer.u32(static_cast<std::uint32_t>(image.lineages.size()));
  writer.u32(static_cast<std::uint32_t>(image.node_count()));
  writer.u32(static_cast<std::uint32_t>(image.edge_count()));
  writer.u32(0);
  writer.u64(static_cast<std::uint64_t>(body.size()));
  while (writer.size() < kHeaderSize) {
    writer.u8(0);
  }

  ByteVector result = writer.data();
  result.insert(result.end(), body.data().begin(), body.data().end());
  const Digest trailer = Digest::hash(ByteSpan(result.data(), result.size()));
  for (std::size_t i = 0; i < kTrailerSize; ++i) {
    result.push_back(static_cast<std::byte>(trailer.data()[i]));
  }
  if (result.size() > limits.max_store_bytes) {
    return Status::failure(Outcome::ResourceLimit, "encoded image exceeds max_store_bytes");
  }
  out = std::move(result);
  return Status::ok();
}

Result<StoreImage> decode_store_image(ByteSpan bytes, const Limits& limits) {
  if (bytes.size() < kHeaderSize + kTrailerSize) {
    return Result<StoreImage>::failure(Outcome::StoreCorrupt, "store image is shorter than its header and trailer");
  }
  if (bytes.size() > limits.max_store_bytes) {
    return Result<StoreImage>::failure(Outcome::ResourceLimit, "store image exceeds max_store_bytes");
  }
  const auto* raw = reinterpret_cast<const std::uint8_t*>(bytes.data());
  for (std::size_t i = 0; i < 8; ++i) {
    if (raw[i] != static_cast<std::uint8_t>(kMagic[i])) {
      return Result<StoreImage>::failure(Outcome::StoreCorrupt, "bad store magic");
    }
  }
  Reader header(raw + 8, kHeaderSize - 8);
  const std::uint32_t format_version = header.u32();
  const std::uint32_t header_size = header.u32();
  const std::uint32_t graph_version = header.u32();
  const std::uint32_t digest_version = header.u32();
  const std::uint32_t flags = header.u32();
  std::uint32_t reserved = header.u32();
  const std::uint64_t store_generation = header.u64();
  const std::uint64_t epoch = header.u64();
  const std::uint64_t path_generation = header.u64();
  const std::uint64_t policy_generation = header.u64();
  const std::uint64_t evidence_generation = header.u64();
  const std::uint64_t plan_generation = header.u64();
  const std::uint32_t lineage_count = header.u32();
  const std::uint32_t node_count = header.u32();
  const std::uint32_t edge_count = header.u32();
  reserved |= header.u32();
  const std::uint64_t body_bytes = header.u64();
  while (!header.at_end()) {
    reserved |= header.u8();
  }
  if (header.failed() || header_size != kHeaderSize) {
    return Result<StoreImage>::failure(Outcome::StoreCorrupt, "malformed store header");
  }
  if (format_version != kPersistenceFormatVersion || graph_version != kGraphEncodingVersion ||
      digest_version != kDigestEncodingVersion) {
    return Result<StoreImage>::failure(Outcome::UnsupportedVersion,
                                       "unsupported store format or encoding version");
  }
  if ((flags & ~kFlagFences) != 0 || reserved != 0) {
    return Result<StoreImage>::failure(Outcome::StoreCorrupt, "unsupported store flags");
  }
  const std::uint64_t expected_size =
      static_cast<std::uint64_t>(kHeaderSize) + body_bytes + kTrailerSize;
  if (expected_size != bytes.size()) {
    return Result<StoreImage>::failure(Outcome::StoreCorrupt, "store size does not match the header");
  }
  const Digest trailer = Digest::hash(ByteSpan(bytes.data(), bytes.size() - kTrailerSize));
  for (std::size_t i = 0; i < kTrailerSize; ++i) {
    if (trailer.data()[i] != raw[bytes.size() - kTrailerSize + i]) {
      return Result<StoreImage>::failure(Outcome::StoreCorrupt, "store integrity check failed");
    }
  }
  if (lineage_count > limits.max_lineages) {
    return Result<StoreImage>::failure(Outcome::ResourceLimit, "lineage count exceeds the configured bound");
  }
  if (node_count > limits.max_persistence_nodes || edge_count > limits.max_persistence_edges) {
    return Result<StoreImage>::failure(Outcome::ResourceLimit, "record counts exceed the configured bounds");
  }

  StoreImage image;
  image.watermarks.store_generation = ProvenanceGeneration::from_value(store_generation);
  image.watermarks.epoch = CoordinatorEpoch::from_value(epoch);
  image.watermarks.path_authority_generation = PathAuthorityGeneration::from_value(path_generation);
  image.watermarks.policy_generation = PolicyGeneration::from_value(policy_generation);
  image.watermarks.evidence_generation = EvidenceGeneration::from_value(evidence_generation);
  image.watermarks.plan_generation = ConvergencePlanGeneration::from_value(plan_generation);

  Reader reader(raw + kHeaderSize, static_cast<std::size_t>(body_bytes));
  std::uint64_t observed_nodes = 0;
  std::uint64_t observed_edges = 0;
  std::set<ProvenanceNodeId> global_nodes;
  std::set<ProvenanceEdgeId> global_edges;
  std::set<DerivationId> global_derivations;
  std::set<RouteLineageId> global_lineages;
  for (std::uint32_t i = 0; i < lineage_count; ++i) {
    const std::size_t lineage_start = reader.cursor();
    StoredLineage lineage;
    lineage.state.id = RouteLineageId::from_value(reader.u64());
    lineage.state.key.route = RouteId::from_value(reader.u64());
    lineage.state.key.semantic_key = reader.text(0xFFFF'FFFFU);
    const auto lifecycle_raw = reader.u16();
    std::uint32_t lineage_reserved = reader.u16();
    lineage.state.current_route_generation = RouteGeneration::from_value(reader.u64());
    lineage.state.current_node = ProvenanceNodeId::from_value(reader.u64());
    lineage.state.lineage_generation = LineageGeneration::from_value(reader.u64());
    lineage.state.authority_generation = AuthorityGeneration::from_value(reader.u64());
    lineage.state.last_publisher_boot = WorkerBootId::from_value(reader.u64());
    const std::uint32_t nodes = reader.u32();
    const std::uint32_t edges = reader.u32();
    const std::uint32_t attempts = reader.u32();
    lineage_reserved |= reader.u32();
    if (reader.failed()) {
      return Result<StoreImage>::failure(Outcome::StoreCorrupt, "truncated lineage header");
    }
    lineage.state.lifecycle = static_cast<LineageLifecycle>(lifecycle_raw);
    if (!is_known(lineage.state.lifecycle)) {
      return Result<StoreImage>::failure(Outcome::StoreCorrupt, "malformed lineage lifecycle");
    }
    const Status key = check_lineage_key(lineage.state.key, limits);
    if (!key.is_ok()) {
      return Result<StoreImage>::failure(rejection_of(key), key.detail());
    }
    if (lineage_reserved != 0 || lineage.state.id != derive_lineage_id(lineage.state.key)) {
      return Result<StoreImage>::failure(Outcome::StoreCorrupt, "invalid lineage identity");
    }
    if (!global_lineages.insert(lineage.state.id).second) {
      return Result<StoreImage>::failure(Outcome::StoreCorrupt, "duplicate lineage identity");
    }
    if (nodes > limits.max_nodes_per_lineage || edges > limits.max_edges_per_lineage ||
        attempts > limits.max_attempts_per_lineage) {
      return Result<StoreImage>::failure(Outcome::ResourceLimit, "lineage exceeds the configured bounds");
    }
    if (nodes > 0 && !lineage.state.lineage_generation.valid()) {
      return Result<StoreImage>::failure(Outcome::StoreCorrupt, "impossible lineage generation");
    }
    if (nodes == 0 && (lineage.state.current_node.valid() ||
                       lineage.state.current_route_generation.valid())) {
      return Result<StoreImage>::failure(Outcome::StoreCorrupt, "empty lineage claims current route state");
    }
    lineage.nodes.reserve(nodes);
    for (std::uint32_t n = 0; n < nodes; ++n) {
      ProvenanceNode node;
      if (!read_node(reader, node, limits)) {
        return Result<StoreImage>::failure(Outcome::StoreCorrupt, "malformed provenance record");
      }
      if (node.lineage != lineage.state.id) {
        return Result<StoreImage>::failure(Outcome::StoreCorrupt, "record lineage mismatch");
      }
      if (!node.id.valid()) {
        return Result<StoreImage>::failure(Outcome::StoreCorrupt, "invalid record identity");
      }
      if (!global_nodes.insert(node.id).second) {
        return Result<StoreImage>::failure(Outcome::StoreCorrupt, "duplicate provenance record");
      }
      const Status consistency = validate_node_consistency(node);
      if (!consistency.is_ok()) {
        return Result<StoreImage>::failure(Outcome::StoreCorrupt, consistency.detail());
      }
      if (node.kind != NodeKind::CompactedSummary && node.id != derive_node_id(node)) {
        return Result<StoreImage>::failure(Outcome::StoreCorrupt,
                                           "record identity does not match its content");
      }
      if (node.kind == NodeKind::CompactedSummary &&
          node.id != derive_strong_id<ProvenanceNodeId>(node.compacted_digest.value_or(Digest{}))) {
        return Result<StoreImage>::failure(Outcome::StoreCorrupt,
                                           "compaction summary does not match the record it replaced");
      }
      if (node.kind == NodeKind::RouteGeneration && node.route != lineage.state.key.route) {
        return Result<StoreImage>::failure(Outcome::StoreCorrupt,
                                           "route state record belongs to a different route");
      }
      lineage.nodes.push_back(node);
    }
    lineage.edges.reserve(edges);
    for (std::uint32_t e = 0; e < edges; ++e) {
      ProvenanceEdge edge;
      if (!read_edge(reader, edge, limits)) {
        return Result<StoreImage>::failure(Outcome::StoreCorrupt, "malformed derivation edge");
      }
      if (edge.lineage != lineage.state.id) {
        return Result<StoreImage>::failure(Outcome::StoreCorrupt, "edge lineage mismatch");
      }
      if (!global_edges.insert(edge.id).second) {
        return Result<StoreImage>::failure(Outcome::StoreCorrupt, "duplicate derivation edge");
      }
      if (!global_derivations.insert(edge.derivation).second) {
        return Result<StoreImage>::failure(Outcome::StoreCorrupt, "duplicate derivation identity");
      }
      const Status consistency = validate_edge_consistency(edge);
      if (!consistency.is_ok()) {
        return Result<StoreImage>::failure(Outcome::StoreCorrupt, consistency.detail());
      }
      if (edge.derivation != compute_derivation_id(edge) || edge.id != compute_edge_id(edge)) {
        return Result<StoreImage>::failure(Outcome::StoreCorrupt,
                                           "edge identity does not match its content");
      }
      lineage.edges.push_back(edge);
    }
    std::set<std::pair<PublisherId, MutationAttemptId>> known_attempts;
    lineage.attempts.reserve(attempts);
    for (std::uint32_t a = 0; a < attempts; ++a) {
      StoredAttempt attempt;
      if (!read_attempt(reader, attempt, limits)) {
        return Result<StoreImage>::failure(Outcome::StoreCorrupt, "malformed attempt record");
      }
      if (!attempt.publisher.valid() || !attempt.attempt.valid() || !attempt.node.valid()) {
        return Result<StoreImage>::failure(Outcome::StoreCorrupt, "invalid attempt identity");
      }
      if (!known_attempts.emplace(attempt.publisher, attempt.attempt).second) {
        return Result<StoreImage>::failure(Outcome::StoreCorrupt, "duplicate attempt identity");
      }
      lineage.attempts.push_back(attempt);
    }
    const std::size_t record_size = reader.cursor() - lineage_start;
    if (record_size > limits.max_persistence_record_bytes) {
      return Result<StoreImage>::failure(Outcome::ResourceLimit,
                                         "lineage record exceeds max_persistence_record_bytes");
    }
    observed_nodes += lineage.nodes.size();
    observed_edges += lineage.edges.size();
    image.lineages.push_back(std::move(lineage));
  }
  if ((flags & kFlagFences) != 0) {
    const std::uint32_t fences = reader.u32();
    if (reader.failed() || fences == 0 || fences > reader.remaining() / kFenceBytes) {
      return Result<StoreImage>::failure(Outcome::StoreCorrupt, "malformed fence list");
    }
    image.fences.reserve(fences);
    for (std::uint32_t f = 0; f < fences; ++f) {
      StoredFence fence;
      fence.publisher = PublisherId::from_value(reader.u64());
      fence.boot = WorkerBootId::from_value(reader.u64());
      fence.epoch = CoordinatorEpoch::from_value(reader.u64());
      const bool ascending =
          image.fences.empty() || image.fences.back().publisher < fence.publisher ||
          (image.fences.back().publisher == fence.publisher && image.fences.back().boot < fence.boot);
      if (!fence.publisher.valid() || !fence.boot.valid() || !fence.epoch.valid() || !ascending) {
        return Result<StoreImage>::failure(Outcome::StoreCorrupt, "malformed fence list");
      }
      image.fences.push_back(fence);
    }
  }
  if (reader.failed()) {
    return Result<StoreImage>::failure(Outcome::StoreCorrupt, "truncated store body");
  }
  if (!reader.at_end()) {
    return Result<StoreImage>::failure(Outcome::StoreCorrupt, "trailing bytes after the store body");
  }
  if (observed_nodes != node_count || observed_edges != edge_count) {
    return Result<StoreImage>::failure(Outcome::StoreCorrupt, "store record counts disagree");
  }

  // Structural validation: every edge references an existing record of its own lineage and the
  // graph is acyclic. This is an independent check, not a reuse of the writer's assumptions.
  const Limits structural = rebuild_limits(limits);
  for (const StoredLineage& lineage : image.lineages) {
    ProvenanceGraph graph;
    for (const ProvenanceNode& node : lineage.nodes) {
      const Status added = graph.add_node(node, structural);
      if (!added.is_ok()) {
        return Result<StoreImage>::failure(rejection_of(added), added.detail());
      }
    }
    for (const ProvenanceEdge& edge : lineage.edges) {
      const Status added = graph.add_edge(edge, structural);
      if (!added.is_ok()) {
        return Result<StoreImage>::failure(rejection_of(added), added.detail());
      }
    }
    // The lineage state, the correction markers and the attempt ledger name records as well.
    const LineageState& state = lineage.state;
    const ProvenanceNode* current = graph.find_node(state.current_node);
    if (state.current_node.valid() != state.current_route_generation.valid() ||
        (state.current_node.valid() &&
         (current == nullptr || current->kind != NodeKind::RouteGeneration ||
          current->route_generation != state.current_route_generation))) {
      return Result<StoreImage>::failure(Outcome::StoreCorrupt,
                                         "lineage current record is missing or of another generation");
    }
    for (const ProvenanceNode& node : lineage.nodes) {
      if ((node.corrects.has_value() && graph.find_node(*node.corrects) == nullptr) ||
          (node.corrected_by.has_value() && graph.find_node(*node.corrected_by) == nullptr)) {
        return Result<StoreImage>::failure(Outcome::StoreCorrupt, "correction names a missing record");
      }
    }
    for (const StoredAttempt& attempt : lineage.attempts) {
      if (graph.find_node(attempt.node) == nullptr) {
        return Result<StoreImage>::failure(Outcome::StoreCorrupt, "attempt names a missing record");
      }
    }
    const Status structure = graph.validate_structure();
    if (!structure.is_ok()) {
      return Result<StoreImage>::failure(Outcome::StoreCorrupt, structure.detail());
    }
  }
  return Result<StoreImage>::ok(std::move(image));
}

Result<StoreImage> read_store_image(const std::string& path, const Limits& limits) {
  const std::filesystem::path native = to_path(path);
  std::error_code error;
  if (!std::filesystem::is_regular_file(native, error)) {
    return Result<StoreImage>::failure(Outcome::IoFailure, "cannot determine store file size");
  }
  std::FILE* file = open_for_reading(native);
  if (file == nullptr) {
    return Result<StoreImage>::failure(Outcome::IoFailure, "cannot open store file for reading");
  }
  // The size is taken from the open file: the name may be given to a newer image at any moment.
  const std::int64_t size = open_file_size(file);
  if (size < 0 || static_cast<std::uint64_t>(size) > limits.max_store_bytes) {
    static_cast<void>(std::fclose(file));
    return size < 0 ? Result<StoreImage>::failure(Outcome::IoFailure, "cannot determine store file size")
                    : Result<StoreImage>::failure(Outcome::ResourceLimit,
                                                  "store file exceeds max_store_bytes");
  }
  ByteVector bytes(static_cast<std::size_t>(size));
  const std::size_t read = bytes.empty() ? 0 : std::fread(bytes.data(), 1, bytes.size(), file);
  static_cast<void>(std::fclose(file));
  if (read != bytes.size()) {
    return Result<StoreImage>::failure(Outcome::IoFailure, "short read of store file");
  }
  return decode_store_image(ByteSpan(bytes.data(), bytes.size()), limits);
}

Status write_store_image_atomic(const StoreImage& image, const std::string& path, const Limits& limits) {
  ByteVector bytes;
  const Status encoded = encode_store_image(image, bytes, limits);
  if (!encoded.is_ok()) {
    return encoded;
  }
  const std::string temporary = sidecar_path(path);
  const std::filesystem::path temporary_path = to_path(temporary);
  std::FILE* file = nullptr;
#if defined(_WIN32)
  if (_wfopen_s(&file, temporary_path.wstring().c_str(), L"wb") != 0) {
    file = nullptr;
  }
#else
  file = std::fopen(temporary_path.string().c_str(), "wb");
#endif
  if (file == nullptr) {
    return Status::failure(Outcome::IoFailure, "cannot open the temporary store file for writing");
  }
  const std::size_t written = std::fwrite(bytes.data(), 1, bytes.size(), file);
  if (written != bytes.size()) {
    std::fclose(file);
    std::error_code ignored;
    static_cast<void>(std::filesystem::remove(temporary_path, ignored));
    return Status::failure(Outcome::IoFailure, "short write of the temporary store file");
  }
  if (std::fflush(file) != 0) {
    std::fclose(file);
    std::error_code ignored;
    static_cast<void>(std::filesystem::remove(temporary_path, ignored));
    return Status::failure(Outcome::IoFailure, "cannot flush the temporary store file");
  }
#if defined(_WIN32)
  const bool synced = _commit(_fileno(file)) == 0;
#else
  const bool synced = ::fsync(::fileno(file)) == 0;
#endif
  if (!synced) {
    std::fclose(file);
    std::error_code ignored;
    static_cast<void>(std::filesystem::remove(temporary_path, ignored));
    return Status::failure(Outcome::IoFailure, "cannot flush the temporary store file to disk");
  }
  if (std::fclose(file) != 0) {
    std::error_code ignored;
    static_cast<void>(std::filesystem::remove(temporary_path, ignored));
    return Status::failure(Outcome::IoFailure, "cannot close the temporary store file");
  }
  const std::filesystem::path destination = to_path(path);
#if defined(_WIN32)
  // While a reader has the store open (an inspection, an antivirus or indexing
  // scan) the replacing rename fails on Windows until the reader closes the
  // file, so it is retried for a bounded time (about 2 s) instead of losing the
  // write. The system error is read directly: std::filesystem::rename reports a
  // generic one with some runtime libraries.
  for (int attempt = 0;; ++attempt) {
    if (MoveFileExW(temporary_path.c_str(), destination.c_str(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0) {
      return Status::ok();
    }
    const DWORD code = GetLastError();
    const bool transient = code == ERROR_ACCESS_DENIED || code == ERROR_SHARING_VIOLATION ||
                           code == ERROR_LOCK_VIOLATION;
    if (!transient || attempt >= 100) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
#else
  std::error_code error;
  std::filesystem::rename(temporary_path, destination, error);
  if (!error) {
    return sync_directory(destination);
  }
#endif
  std::error_code ignored;
  static_cast<void>(std::filesystem::remove(temporary_path, ignored));
  return Status::failure(Outcome::IoFailure, "cannot replace the store file atomically");
}

// ---------------------------------------------------------------------------
// Store-level persistence
// ---------------------------------------------------------------------------

namespace {

/// True when a compacted record was an administrative action: it acted on another record.
[[nodiscard]] bool summarises_action(const ProvenanceGraph& graph, ProvenanceNodeId id) {
  for (const ProvenanceEdge& edge : graph.outgoing_edges(id)) {
    if (edge.type == EdgeType::Withdraws || edge.type == EdgeType::Revalidates ||
        edge.type == EdgeType::Invalidates) {
      return true;
    }
  }
  for (const ProvenanceEdge& edge : graph.incoming_edges(id)) {
    if (edge.type == EdgeType::RevokedBy || edge.type == EdgeType::RetiredBy) {
      return true;
    }
  }
  return false;
}

}  // namespace

Status ProvenanceStore::Impl::reserve_stored_record(const Lineage& lineage,
                                                    const NormalizedPublication& request,
                                                    const ProvenanceNode& node,
                                                    const std::vector<ProvenanceEdge>& edges) {
  const bool link = request.kind == PublishKind::Link;
  if (!link) {
    const Status consistency = validate_node_consistency(node);
    if (!consistency.is_ok()) {
      return consistency;
    }
  }
  std::size_t added_edges = edges.size();
  std::size_t added = link ? 0 : node_bytes(node);
  for (const ProvenanceEdge& edge : edges) {
    added += edge_bytes(edge);
  }
  if (request.kind == PublishKind::Correction) {
    // The replacement re-binds the causal predecessors of the corrected record.
    for (const ProvenanceEdge& edge : lineage.graph.outgoing_edges(request.target)) {
      if (edge_type_is_successor_relation(edge.type)) {
        added += edge_bytes(edge);
        added_edges += 1;
      }
    }
  }
  added += attempt_bytes(added_edges);
  std::size_t attempts = 0;
  for (const auto& entry : lineage.attempts) {
    attempts += attempt_bytes(entry.second.edges.size());
  }
  const std::size_t fixed = lineage_header_bytes(lineage.state) + attempts + added;
  std::size_t record = fixed + lineage.graph.node_count() * kLargestNodeBytes +
                       lineage.graph.edge_count() * kLargestEdgeBytes;
  if (record > limits.max_persistence_record_bytes) {
    // Only a lineage near the bound is measured exactly.
    record = fixed;
    for (const ProvenanceNode& existing : lineage.graph.nodes_in_order()) {
      record += node_bytes(existing);
    }
    for (const ProvenanceEdge& existing : lineage.graph.edges_in_order()) {
      record += edge_bytes(existing);
    }
  }
  if (record > limits.max_persistence_record_bytes) {
    return Status::failure(
        Outcome::ResourceLimit,
        "lineage record would exceed max_persistence_record_bytes and could not be saved: compact it");
  }
  std::unique_lock<std::shared_mutex> lock(index_mutex);
  const bool fresh = !link && node_owner.find(node.id) == node_owner.end();
  if (fresh && node_owner.size() >= limits.max_persistence_nodes) {
    return Status::failure(Outcome::ResourceLimit, "max_persistence_nodes reached");
  }
  if (stored_edges + added_edges > limits.max_persistence_edges) {
    return Status::failure(Outcome::ResourceLimit, "max_persistence_edges reached");
  }
  if (fresh) {
    node_owner.emplace(node.id, lineage.state.id);
  }
  stored_edges += added_edges;
  return Status::ok();
}

Result<StoreImage> ProvenanceStore::export_image() const {
  StoreImage image;
  std::vector<std::shared_ptr<Lineage>> lineages;
  std::vector<std::shared_lock<std::shared_mutex>> locks;
  {
    std::shared_lock<std::shared_mutex> registry_lock(impl_->registry_mutex);
    lineages.reserve(impl_->lineages.size());
    for (const auto& entry : impl_->lineages) {
      lineages.push_back(entry.second);
    }
    locks.reserve(lineages.size());
    for (const std::shared_ptr<Lineage>& lineage : lineages) {
      locks.emplace_back(lineage->mutex);
    }
    image.watermarks = impl_->read_watermarks();
    for (const std::shared_ptr<Lineage>& lineage : lineages) {
      StoredLineage stored;
      stored.state = lineage->state;
      stored.nodes = lineage->graph.nodes_in_order();
      stored.edges = lineage->graph.edges_in_order();
      stored.attempts.reserve(lineage->attempts.size());
      for (const auto& entry : lineage->attempts) {
        StoredAttempt attempt;
        attempt.publisher = entry.first.publisher;
        attempt.attempt = entry.first.attempt;
        attempt.request = entry.second.request;
        attempt.node = entry.second.node;
        attempt.edges = entry.second.edges;
        attempt.outcome = entry.second.outcome;
        attempt.lifecycle = entry.second.lifecycle;
        attempt.currentness = entry.second.currentness;
        stored.attempts.push_back(std::move(attempt));
      }
      image.lineages.push_back(std::move(stored));
    }
  }
  {
    // A fence is permanent, so it is stored; live sessions are not.
    std::lock_guard<std::mutex> lock(impl_->publisher_mutex);
    for (const auto& entry : impl_->publishers) {
      if (!entry.second.live) {
        image.fences.push_back(
            StoredFence{entry.first.publisher, entry.first.boot, entry.second.identity.epoch});
      }
    }
  }
  return Result<StoreImage>::ok(std::move(image));
}

Status ProvenanceStore::save(const std::string& path) const {
  if (path.empty()) {
    return Status::failure(Outcome::MalformedRequest, "store path is required");
  }
  const std::lock_guard<std::mutex> save_guard(impl_->save_mutex);
  Result<StoreImage> image = export_image();
  if (!image.has_value()) {
    return Status::failure(image.outcome(), image.detail());
  }
  return write_store_image_atomic(image.value(), path, impl_->limits);
}

Status ProvenanceStore::load(const std::string& path) {
  if (path.empty()) {
    return Status::failure(Outcome::MalformedRequest, "store path is required");
  }
  Result<StoreImage> decoded = read_store_image(path, impl_->limits);
  if (!decoded.has_value()) {
    return Status::failure(decoded.outcome(), decoded.detail());
  }
  StoreImage& image = decoded.value();
  const Limits structural = rebuild_limits(impl_->limits);
  std::uint64_t stored_edges = 0;

  std::map<RouteLineageId, std::shared_ptr<Lineage>> lineages;
  std::map<RouteId, RouteLineageId> route_index;
  for (StoredLineage& stored : image.lineages) {
    auto lineage = std::make_shared<Lineage>();
    lineage->state = stored.state;
    lineage->state.history_node_count = 0;
    lineage->state.compacted_node_count = 0;
    for (const ProvenanceNode& node : stored.nodes) {
      const Status added = lineage->graph.add_node(node, structural);
      if (!added.is_ok()) {
        return Status::failure(Outcome::StoreCorrupt,
                               std::string("stored record rejected: ") + added.detail());
      }
    }
    for (const ProvenanceEdge& edge : stored.edges) {
      const Status added = lineage->graph.add_edge(edge, structural);
      if (!added.is_ok()) {
        return Status::failure(Outcome::StoreCorrupt,
                               std::string("stored derivation rejected: ") + added.detail());
      }
    }
    const Status structure = lineage->graph.validate_structure();
    if (!structure.is_ok()) {
      return Status::failure(Outcome::StoreCorrupt,
                             std::string("stored lineage is inconsistent: ") + structure.detail());
    }
    for (const StoredAttempt& attempt : stored.attempts) {
      AttemptRecord record;
      record.request = attempt.request;
      record.node = attempt.node;
      record.edges = attempt.edges;
      record.outcome = attempt.outcome;
      record.lifecycle = attempt.lifecycle;
      record.currentness = attempt.currentness;
      lineage->attempts.emplace(AttemptKey{attempt.publisher, attempt.attempt}, std::move(record));
    }
    // Conservative recovery: a record that was current only because a live session vouched for
    // it is not current after a restart, and neither is one whose session had already ended.
    // Both ask for revalidation. Their history is untouched.
    const std::vector<ProvenanceNode> nodes = lineage->graph.nodes_in_order();
    for (const ProvenanceNode& node : nodes) {
      const bool session_bound = node.currentness == Currentness::Current ||
                                 node.currentness == Currentness::FencedPublisher;
      const bool declared = node.lifecycle == NodeLifecycle::Declared;
      if (session_bound && (declared || node.lifecycle == NodeLifecycle::Current)) {
        const Status demoted = lineage->graph.update_node_state(
            node.id, declared ? NodeLifecycle::Declared : NodeLifecycle::RevalidationRequired,
            Currentness::RevalidationRequired, true);
        if (!demoted.is_ok()) {
          return Status::failure(Outcome::StoreCorrupt,
                                 std::string("recovery could not demote a record: ") + demoted.detail());
        }
      }
    }
    for (const ProvenanceNode& node : lineage->graph.nodes_in_order()) {
      if (node_is_history_record(node)) {
        lineage->state.history_node_count += 1;
      }
      if (node.kind == NodeKind::CompactedSummary) {
        lineage->state.compacted_node_count += 1;
      }
    }
    lineage->state.node_count = lineage->graph.node_count();
    lineage->state.edge_count = lineage->graph.edge_count();
    if (lineage->state.current_node.valid() &&
        lineage->graph.find_node(lineage->state.current_node) == nullptr) {
      return Status::failure(Outcome::StoreCorrupt, "stored lineage current record is missing");
    }
    if (lineages.find(stored.state.id) != lineages.end()) {
      return Status::failure(Outcome::StoreCorrupt, "duplicate lineage identity");
    }
    // A lineage is identified by its route and its semantic key, so one route may have several.
    route_index.try_emplace(stored.state.key.route, stored.state.id);
    stored_edges += lineage->state.edge_count;
    lineages.emplace(stored.state.id, std::move(lineage));
  }

  {
    std::unique_lock<std::shared_mutex> registry_lock(impl_->registry_mutex);
    std::unique_lock<std::shared_mutex> index_lock(impl_->index_mutex);
    impl_->lineages = std::move(lineages);
    impl_->route_index = std::move(route_index);
    impl_->node_owner.clear();
    impl_->route_generation_index.clear();
    impl_->path_index.clear();
    impl_->path_authority_index.clear();
    impl_->policy_index.clear();
    impl_->evidence_index.clear();
    impl_->boot_index.clear();
    impl_->publisher_index.clear();
    impl_->watermarks = image.watermarks;
    impl_->stored_edges = stored_edges;
    // The recovered epoch has to be re-established by a greater one, also after a second load.
    impl_->epoch_bootstrapped = false;
    for (const auto& entry : impl_->lineages) {
      for (const ProvenanceNode& node : entry.second->graph.nodes_in_order()) {
        impl_->node_owner[node.id] = entry.first;
        if (node.kind == NodeKind::RouteGeneration) {
          // A corrected record stays visible, but its replacement speaks for the generation.
          auto& generations = impl_->route_generation_index[node.route];
          if (node.corrected_by.has_value()) {
            generations.try_emplace(node.route_generation, node.id);
          } else {
            generations[node.route_generation] = node.id;
          }
        }
        if (node.bindings.path.has_value()) {
          impl_->path_index[node.bindings.path->path].insert(node.id);
          impl_->path_authority_index[node.bindings.path->generation].insert(node.id);
        }
        if (node.bindings.planner.has_value()) {
          impl_->path_index[node.bindings.planner->selected_path].insert(node.id);
        }
        if (node.bindings.policy.has_value()) {
          impl_->policy_index[node.bindings.policy->generation].insert(node.id);
        }
        if (node.bindings.adaptation.has_value()) {
          impl_->policy_index[node.bindings.adaptation->policy].insert(node.id);
          impl_->evidence_index[node.bindings.adaptation->evidence].insert(node.id);
        }
        impl_->boot_index[node.authority.publisher.boot].insert(node.id);
        impl_->publisher_index[node.authority.publisher.publisher].insert(node.id);
      }
      // A compacted route state still answers for its generation. Summaries of administrative
      // actions name the generation of their target and must not take its place.
      for (const ProvenanceNode& node : entry.second->graph.nodes_in_order()) {
        if (node.kind == NodeKind::CompactedSummary && node.route == entry.second->state.key.route &&
            !summarises_action(entry.second->graph, node.id)) {
          impl_->route_generation_index[node.route].try_emplace(node.route_generation, node.id);
        }
      }
    }
  }
  {
    // Live session authority is never restored by a load; a fence is permanent.
    std::lock_guard<std::mutex> lock(impl_->publisher_mutex);
    impl_->publishers.clear();
    for (const StoredFence& fence : image.fences) {
      PublisherRecord record;
      record.identity = PublisherIdentity{fence.publisher, fence.boot, fence.epoch};
      record.fenced = true;
      impl_->publishers.emplace(PublisherKey{fence.publisher, fence.boot}, record);
    }
  }
  impl_->recovered = true;

  std::vector<std::shared_ptr<Lineage>> lineages_snapshot;
  {
    std::shared_lock<std::shared_mutex> registry_lock(impl_->registry_mutex);
    for (const auto& entry : impl_->lineages) {
      lineages_snapshot.push_back(entry.second);
    }
  }
  for (const std::shared_ptr<Lineage>& lineage : lineages_snapshot) {
    std::unique_lock<std::shared_mutex> lock(lineage->mutex);
    impl_->reevaluate_all(*lineage);
  }
  return Status::ok(Outcome::Updated, "store loaded and recovered");
}

}  // namespace route_provenance