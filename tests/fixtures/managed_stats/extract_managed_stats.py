#!/usr/bin/env python3
"""Extract the production stats methods for offline replay.

The fixture must run the production code, not a model: the shared types and
every method touched by the counters (confirm_output, outputManaged,
submit_rx, count_rx_failure, the packet callbacks, the data-path gate) are
copied verbatim from the patched tree into generated .inc files. Only the
BSD seam (ifnet counters, ifnet_input, mbufs, bpf) is faked by
fake_stats_bsd.cpp.

Anchors are exact whole-line matches against the current shape, and each
extracted definition runs to the first column-0 closing brace. Anything
moved raises AnchorError and nothing is emitted, so a fixture can never
silently test a drifted function. No statement inside any extracted body is
pinned: a body may be rewritten freely as long as the signature line and the
column-0 closing brace keep their shape.

Emitted into --out (default build/managed_stats):
  generated_stats_path.inc    the real NetworkDataPath callback struct
  generated_stats_decls.inc   Statistics, RxFailures, RxBatch, data_path,
                              the packet callback declarations, the members
  generated_stats_impl.inc    the nine extracted RdmaNetwork definitions
"""
import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


class AnchorError(Exception):
    pass


def lines_of(rel):
    path = ROOT / rel
    if not path.is_file():
        raise AnchorError("missing %s" % rel)
    return path.read_text().splitlines(keepends=True)


def one_index(ls, text, label):
    hits = [i for i, line in enumerate(ls) if line.rstrip("\n") == text]
    if len(hits) != 1:
        raise AnchorError("%s: %r matched %d lines, need exactly 1"
                          % (label, text, len(hits)))
    return hits[0]


def balanced(ls, start, label):
    depth = 0
    for i in range(start, len(ls)):
        depth += ls[i].count("{") - ls[i].count("}")
        if depth == 0:
            if i == start and "{" not in ls[i]:
                raise AnchorError("%s: anchor line opens nothing" % label)
            return i
    raise AnchorError("%s: braces never balance" % label)


def col0_close(ls, start, label):
    for i in range(start, len(ls)):
        if ls[i].rstrip("\n") == "}":
            return i
    raise AnchorError("%s: no column-0 closing brace found" % label)


def definition(cpp, signature, label):
    start = one_index(cpp, signature, label)
    return "".join(cpp[start:col0_close(cpp, start, label) + 1])


def block(hpp, anchor, label):
    start = one_index(hpp, anchor, label)
    return "".join(hpp[start:balanced(hpp, start, label) + 1])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(ROOT / "build" / "managed_stats"))
    args = parser.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    hpp = lines_of("driver/kext/rdma_network.hpp")
    cpp = lines_of("driver/kext/rdma_network.cpp")

    path_inc = block(hpp, "struct NetworkDataPath {", "NetworkDataPath")

    decls = [
        block(hpp, "    struct Statistics {", "Statistics"),
        block(hpp, "    struct RxFailures {", "RxFailures"),
        block(hpp, "    struct RxBatch {", "RxBatch"),
        "".join(hpp[one_index(hpp, line, "api")] for line in [
            "    errno_t outputManaged(mbuf_t packets);",
            "    errno_t submit_rx(RxBatch &batch);",
            "    void credit_rx(const RxBatch::Item &it);",
            "    bool handoff_start(unsigned lanes);",
            "    void handoff_cancel();",
            "    void handoff_stop();",
            "    errno_t handoff_submit(RxBatch &batch);",
            "    void handoff_deliver(mbuf_t head,unsigned packets,uint32_t bytes);",
            "    void confirm_output(uint32_t packets,uint32_t bytes);",
            "    void count_rx_failure(cx5::EthernetReceiveStage stage,int error,"
            "uint16_t bytes);",
        ]),
        block(hpp, "    void data_path(bool enable) {", "data_path-set"),
        block(hpp, "    bool data_path() const {", "data_path-get"),
        "".join(hpp[
            one_index(hpp, "    static void *packet_next(void *,void *packet);",
                      "packet-next-decl"):
            one_index(hpp,
                      "                                cx5::EthernetTxPiece *out,"
                      "size_t capacity);",
                      "packet-pieces-decl") + 1]),
        "".join(hpp[one_index(hpp, line, "member")] for line in [
            "    ifnet_t interface_=nullptr;",
            "    bool managed_=false;",
            "    RxHandoff handoff_{};",
            "    IOLock *handoff_probe_lock_=nullptr;",
            "    uint8_t handoff_credit_=0; // 0 unknown, 1 the stack counts, 2 the driver does",
            "    uint64_t handoff_refused_=0;",
            "    bool data_live_=false;",
            "    bool if_up_=false;",
            "    NetworkDataPath path_{};",
            "    Statistics statistics_{};",
            "    RxFailures rx_failures_{};",
            "    uint64_t out_down_=0;",
            "    uint64_t out_full_untold_=0;",
            "    bool out_full_quiet_=false;",
            "    static constexpr uint8_t rx_credit_learning=0, rx_credit_stack=1, "
            "rx_credit_ours=2;",
            "    static constexpr uint32_t rx_credit_lists=32;",
            "    uint8_t rx_credit_mode_=rx_credit_learning;",
            "    uint32_t rx_credit_votes_=0;",
            "    bool rx_credit_last_=false;",
        ]),
    ]

    impls = [
        definition(cpp, "void *RdmaNetwork::packet_next(void *,void *packet) {",
                   "packet-next"),
        definition(cpp, "uint32_t RdmaNetwork::packet_length(void *,void *packet) {",
                   "packet-length"),
        definition(cpp, "size_t RdmaNetwork::packet_read(void *,void *packet,"
                        "uint64_t offset,uint8_t *destination,", "packet-read"),
        definition(cpp, "void RdmaNetwork::packet_release(void *context,void *packet) {",
                   "packet-release"),
        definition(cpp, "bool RdmaNetwork::packet_offload(void *,void *packet,"
                        "cx5::EthernetTxMetadata &metadata) {", "packet-offload"),
        definition(cpp, "size_t RdmaNetwork::packet_pieces(void *context,void *packet,"
                        "uint64_t offset,uint32_t length,", "packet-pieces"),
        definition(cpp, "void RdmaNetwork::count_rx_failure("
                        "cx5::EthernetReceiveStage stage,int error,",
                   "count_rx_failure"),
        definition(cpp, "void RdmaNetwork::confirm_output(uint32_t packets,"
                        "uint32_t bytes) {", "confirm_output"),
        definition(cpp, "errno_t RdmaNetwork::outputManaged(mbuf_t packets) {",
                   "outputManaged"),
        definition(cpp, "errno_t RdmaNetwork::submit_rx(RxBatch &batch) {",
                   "submit_rx"),
    ]
    if impls[-1].count("ifnet_input(") != 1:
        raise AnchorError("submit_rx no longer hands the list to ifnet_input")
    impls += [definition(cpp, line, line) for line in [
        "void RdmaNetwork::credit_rx(const RxBatch::Item &it) {",
        "bool RdmaNetwork::handoff_start(unsigned lanes) {",
        "void RdmaNetwork::handoff_cancel() {",
        "void RdmaNetwork::handoff_stop() {",
        "errno_t RdmaNetwork::handoff_submit(RxBatch &batch) {",
        "void RdmaNetwork::handoff_deliver(mbuf_t head,unsigned packets,uint32_t bytes) {",
    ]]

    header = "/* Generated by tests/fixtures/managed_stats/extract_managed_stats.py. " \
             "Verbatim production code; do not edit. */\n"
    (out / "generated_stats_path.inc").write_text(header + path_inc)
    (out / "generated_stats_decls.inc").write_text(header + "\n".join(decls))
    (out / "generated_stats_impl.inc").write_text(header + "\n".join(impls))
    print("extracted %d impl definitions to %s" % (len(impls), out))


if __name__ == "__main__":
    try:
        main()
    except AnchorError as error:
        raise SystemExit("extract-managed-stats: %s" % error)
