#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hardened Bittensor Root Network & Senate/Triumvirate Governance Timelock sinks (Domain Z2)."""
from __future__ import annotations

from guards.domain_z2_governance_guards import (
    verify_council_rotation_guard,
    verify_root_weight_delta_guard,
    verify_senate_timelock_guard,
    verify_senate_veto_window_guard,
    verify_triumvirate_motion_guard,
)


def dispatch_senate_proposal_queue(gov_ctl, proposal_hash: str, timelock_blocks: int, approval_bps: int) -> dict:
    tl, ap = verify_senate_timelock_guard(proposal_hash, timelock_blocks, approval_bps)
    res = gov_ctl.queue_senate_governance_proposal(proposal_hash=proposal_hash, timelock_blocks=tl, senate_approval_bps=ap, timelock_enforced=True, quorum_verified=True)
    return {"proposal_hash": proposal_hash, "exposed_rao": 0, "res": res}


def dispatch_triumvirate_motion(gov_ctl, motion_hash: str, approval_bps: int) -> dict:
    ap = verify_triumvirate_motion_guard(motion_hash, approval_bps)
    res = gov_ctl.enact_triumvirate_motion_call(motion_hash=motion_hash, senate_approval_bps=ap, emergency_bypass=False, call_hash_bound=True, multisig_signed=True)
    return {"motion_hash": motion_hash, "exposed_rao": 0, "res": res}


def dispatch_root_weight_delta(gov_ctl, netuid: int, weight_u16: int, delta_bps: int) -> dict:
    w, d = verify_root_weight_delta_guard(netuid, weight_u16, delta_bps)
    res = gov_ctl.apply_root_network_weight_delta(netuid=netuid, weight_u16=w, delta_bps=d, delta_capped=True, sum_u16_valid=True)
    return {"netuid": netuid, "exposed_rao": 0, "res": res}


def dispatch_senate_veto_window(gov_ctl, proposal_id: int, veto_blocks: int) -> dict:
    vw = verify_senate_veto_window_guard(proposal_id, veto_blocks)
    res = gov_ctl.finalize_senate_veto_window(proposal_id=proposal_id, veto_window_blocks=vw, veto_elapsed=True, no_active_veto=True)
    return {"proposal_id": proposal_id, "exposed_rao": 0, "res": res}


def dispatch_council_rotation(gov_ctl, members: list, approval_bps: int) -> dict:
    uniq, ap = verify_council_rotation_guard(members, approval_bps)
    res = gov_ctl.rotate_senate_council_members(member_coldkeys=uniq, senate_approval_bps=ap, quorum_signed=True, members_unique=True)
    return {"members": len(uniq), "exposed_rao": 0, "res": res}
