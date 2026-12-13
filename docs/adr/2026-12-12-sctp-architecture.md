<!--
SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
SPDX-License-Identifier: MIT
-->

# SCTP architecture program · December 12, 2026

**Status** Completed on December 12, 2026. Three independent tracks, one implementation slice each. [Source baseline](https://github.com/the-sarge/sctp/tree/c16605b0408ca4716889e1bee8526bcb3675e1d5). The plans own the current contracts. The program tracker owns issue links, readiness and completion. See [program #165](https://github.com/the-sarge/sctp/issues/165) for the completion record.

## Tracks and initial frontier

| Track | Normative plan | Parent issue | Slice | Blocked by | Size | Initial status |
| --- | --- | --- | --- | --- | --- | --- |
| HS | [Handshake negotiation](2026-12-12-handshake-negotiation.md) | [#159](https://github.com/the-sarge/sctp/issues/159) | HS1 | None | 1 PR | Frontier |
| RT | [Negotiated recovery test setup](2026-12-12-recovery-test-setup.md) | [#160](https://github.com/the-sarge/sctp/issues/160) | RT1 | None | 1 PR | Frontier |
| FP | [FORWARD-TSN construction](2026-12-12-forward-tsn-construction.md) | [#161](https://github.com/the-sarge/sctp/issues/161) | FP1 | None | 1 PR | Frontier |

**Recommended order** HS1 first for a demonstrated delivery failure, then RT1 so the existing recovery tests exercise an explicitly negotiated mode before FP1 simplifies construction. Stop after those three and reassess. There are no cross-track or internal blocking edges. HS1, RT1 and FP1 can proceed in parallel in distinct worktrees. Their scopes are separate even where the same file is involved. RT1 uses the existing out-of-band establishment calculation. FP1 is independently testable through the existing packet cases. Test setup improvements are not a prerequisite for shipped behavior.

## Decisions without implementation in this program

These outcomes have no dispatchable child. Keep the association lock and orchestration, congestion and burst controls, inbound reset ownership, timer model, stream ownership, public configuration and wire formats settled by the [December 5](2026-12-05-sctp-architecture.md), [December 6](2026-12-06-sctp-architecture.md) and [December 7](2026-12-07-sctp-architecture.md) programs.

- **Optional reassembly cleanup. Do not do this now.** Readiness and read duplicate the next-message decision in `reassembly_queue.go:463–597`. Existing behavior held for both formats with and without a forward. A short read preserved three bytes, then retry delivered fragmented unordered XY before ordered O with the original payload types. `association_test.go:2489–2496` reads from s1 but checks s0. **Revisit if** delivery rules next change or a reader mismatch is reproduced. Start with a retry on s1. Share a side-effect-free selection inside the queue, preferring complete unordered messages then due ordered messages including older complete ones retained after a forward. Consume only after successful copy. Keep format-specific assembly, index cleanup, sequence arithmetic, stream locking, wakeups and drain before EOF at `stream.go:171–195,245–319`. **Do not do this** with a generic queue, cached readiness or another lock. They add invalidation obligations. **Revisit if** `none: rejected on merit` for those mechanisms.
- **Defer broader sender scheduling. Do not do this now.** A reply through TSN 101 can still leave T3 owing 102 (`sender_recovery_test.go:956–988`). `sender_recovery.go:70–119,157–184` already owns deadlines and coverage. Only SACK shares work queued at packet entry, while both SACK and SHUTDOWN can count publication during a callback (`inbound_packet.go:705–745`). Preserve distinct acknowledgement and shutdown completion, timer wakeups, deadlines and queue drains. **Revisit if** a missed, redundant or late notice is reproduced or policy still requires duplicate request decisions after FP1. Consider only private sender choices then. **Do not do this** with one pending flag. It loses partial coverage. **Revisit if** `none: rejected on merit`.
- **Close standalone reply-space work. Do not do this** by extracting a general allocator. The packet owner already knows why it reserves a performed reset before notification, stages a repeat, moves a result for a mandatory echo or omits a diagnostic (`inbound_packet.go:187–304,332–417,747–776`). Its closing queue has a longer lifetime. Preserve the 39/40 byte and 1200 byte layout cases in `association_control_reply_test.go:17–89` and `closing_replies_test.go:460–504`. **Revisit if** actual and reserved sizes diverge or a new reply repeats a reservation and move. Prefer shared padded arithmetic inside that owner.
- **Local INIT construction is opportunistic. Do not do this as a standalone change** or bundle it with HS1. The client's and driver's local offers overlap at `association.go:771–783` and `association_driver_test.go:150–159`, but sharing assignments cannot select remote settings. **Revisit if** advertised fields change. Share local credit, extensions and checksum ordering where identical, compare independently decoded offers and retain SNAP's fresh tag, TSN, maximum counts and validation at `association.go:4983–5006`. Keep the independent synthetic peer and INIT ACK's cookie-first parameters, checksum ordering and stream limits (`association.go:2243–2258`). A field-for-field wrapper would hide no decision. **Revisit if** `none: rejected on merit` for that wrapper.

## Binding decisions

Use [the glossary](../../GLOSSARY.md). Each named slice is one child issue, one intended pull request and one OmniFocus task. Dispatch separately with `$implement-architecture-slice`. Parents and the program tracker are pointers. Preserve behavior outside the named change, one owner per fact, authority completeness and the declared absence of transitional seams. No new maintained verification aid is approved. The shared review-loop and contract-closure protocols govern through publication and the post-merge completion account. After merge record the dev-journal account, reconcile issue and task state and complete the slice task. The program's plan commit and live tracking status are separate from certification of an implementation head.
