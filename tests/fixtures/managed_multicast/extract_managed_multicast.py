#!/usr/bin/env python3
"""Extract the managed multicast state machine for offline replay.

The fixture must run the production code, not a model: every managed
declaration, every RdmaNetwork::managed_* definition and the shared row
parser are copied verbatim from the patched tree into generated .inc files.
normalizer policy is not copied at all: the fixture includes the real
driver/kext/managed_multicast.hpp directly, so the normalizer under test is the
file the driver compiles.

Anchors are exact whole-line matches against the v5 shape. Anything moved
raises AnchorError and nothing is emitted, so a fixture can never silently
test a drifted function.

Emitted into --out (default build/managed_multicast):
  generated_managed_structs.inc   ManagedMulticastFailure + Status structs
  generated_network_path.inc      the real NetworkDataPath callback struct
  generated_managed_api.inc       the ten public managed prototypes
  generated_managed_private.inc   the three private managed prototypes
  generated_managed_fields.inc    the managed member block
  generated_managed_support.inc   NetworkDataPath path_{} and
                                  bool multicast_programming_=false
  generated_managed_impl.inc      row parser + all managed_* definitions
"""
from pathlib import Path
import argparse
import hashlib
import sys

ROOT = Path(__file__).resolve().parents[3]


class AnchorError(Exception):
    pass


def load(rel):
    p = ROOT / rel
    if not p.is_file():
        raise AnchorError("missing %s" % rel)
    return p.read_text().splitlines(keepends=True)


def line_at(ls, i, label):
    if not 0 <= i < len(ls):
        raise AnchorError("%s: index %d out of range" % (label, i))
    return ls[i].rstrip("\n")


def exact(ls, text, label):
    hits = [i for i, l in enumerate(ls) if l.rstrip("\n") == text]
    if len(hits) != 1:
        raise AnchorError("%s: %r matched %d lines, need exactly 1"
                          % (label, text, len(hits)))
    return hits[0]


def run(ls, start, stop_incl, label, after=None):
    if stop_incl < start:
        raise AnchorError("%s: run end before start" % label)
    if after is not None and line_at(ls, stop_incl + 1, label) != after:
        raise AnchorError("%s: line after run is %r, need %r"
                          % (label, line_at(ls, stop_incl + 1, label), after))
    return "".join(ls[start:stop_incl + 1])


def closing_struct(ls, start, label):
    for i in range(start, len(ls)):
        if ls[i].rstrip("\n") == "};":
            return i
    raise AnchorError("%s: no closing brace found" % label)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "build" / "managed_multicast"))
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    hp = "driver/kext/rdma_network.hpp"
    cp = "driver/kext/rdma_network.cpp"
    nh = "driver/kext/managed_multicast.hpp"
    h, c = load(hp), load(cp)
    n = load(nh)

    # normalizer policy: the real file, guarded by contract, included by the
    # fixture via -Idriver/kext; only its contract lines are checked here.
    joined = "".join(n)
    if ("constexpr uint32_t managed_multicast_extra_limit = 15;" not in joined
            or "class ManagedMulticastNormalizer" not in joined):
        raise AnchorError("managed_multicast.hpp does not carry the "
                          "15-extra normalizer contract")

    # hpp: the two status structs, verbatim.
    s0 = exact(h, "struct ManagedMulticastFailure {", "P_STRUCT")
    s1 = closing_struct(h, exact(h, "struct ManagedMulticastStatus {", "P_STRUCT2"),
                        "P_STRUCT2")
    # the real firmware callback struct the fields reference
    p0 = exact(h, "struct NetworkDataPath {", "P_PATH")
    p1 = closing_struct(h, p0, "P_PATH")
    # public managed API, verbatim
    a0 = exact(h, "    bool managed_init(const uint8_t mac[6]);", "P_API")
    a1 = exact(h, "    ManagedMulticastStatus managed_multicast_status() const;",
               "P_API")
    # private managed prototypes, verbatim
    v0 = exact(h, "    uint64_t managed_begin_list();", "P_PRIV")
    v1 = exact(h, "                               uint8_t (*installed)[6],"
                  "uint32_t &installed_count);", "P_PRIV")
    # managed member block, verbatim
    f0 = exact(h, "    IOSimpleLock *managed_lock_=nullptr;", "P_FIELDS")
    f1 = exact(h, "    uint32_t managed_installed_count_=0;", "P_FIELDS")
    # the two pre-existing members the extracted functions touch
    sup = [exact(h, "    NetworkDataPath path_{};", "P_PATHFIELD"),
           exact(h, "    bool multicast_programming_=false;", "P_PROGRAMMING")]

    # cpp: row parser through managed_multicast_status, verbatim.
    e = exact(c, "enum class ManagedRow { ok, ignore, malformed };", "P_IMPL")
    if line_at(c, e - 1, "P_IMPL") != "namespace {":
        raise AnchorError("P_IMPL: namespace preamble moved")
    start = e - 1
    # The managed block ends just before the next definition.
    attach = exact(c, "bool RdmaNetwork::set_lro(bool enable) {", "P_ATTACH")
    end = attach - 1
    while end is not None and end > start and ls_end_blank(c, end):
        end -= 1
    if end is None or line_at(c, end, "P_IMPL") != "}":
        raise AnchorError("P_IMPL: managed block does not end on a closing brace")

    pieces = {
        "generated_managed_structs.inc": run(h, s0, s1, "P_STRUCT"),
        "generated_network_path.inc": run(h, p0, p1, "P_PATH"),
        "generated_managed_api.inc": run(h, a0, a1, "P_API"),
        "generated_managed_private.inc": run(h, v0, v1, "P_PRIV"),
        "generated_managed_fields.inc": run(h, f0, f1, "P_FIELDS"),
        "generated_managed_support.inc": "".join(h[i] for i in sup),
        "generated_managed_impl.inc": run(c, start, end, "P_IMPL"),
    }
    for name, data in pieces.items():
        (out / name).write_text(data)
        print("%s sha256 %s (%d bytes)"
              % (name, hashlib.sha256(data.encode()).hexdigest(), len(data)))
    print("%s sha256 %s (real normalizer header, included directly)"
          % (nh, hashlib.sha256("".join(n).encode()).hexdigest()))
    print("sources: %s %s" % (hp, cp))
    return 0


def ls_end_blank(ls, i):
    return ls[i].strip() == ""


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AnchorError as e:
        print("anchor failure: %s" % e, file=sys.stderr)
        sys.exit(2)
