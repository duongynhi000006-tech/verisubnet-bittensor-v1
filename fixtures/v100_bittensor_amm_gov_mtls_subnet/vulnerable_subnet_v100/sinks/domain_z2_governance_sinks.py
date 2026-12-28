#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Vulnerable Bittensor Root Network & Senate/Triumvirate Governance Timelock sinks (Domain Z2)."""
from __future__ import annotations

RAO_PER_TAO = 1_000_000_000
BPS_DENOMINATOR = 10_000
U16_MAX = 65_535
SENATE_TIMELOCK_MIN_BLOCKS = 7_200
SENATE_SUPERMAJORITY_BPS = 6_667
SENATE_VETO_MIN_BLOCKS = 1_440
ROOT_WEIGHT_MAX_DELTA_BPS = 1_500


def dispatch_senate_proposal_queue(gov_ctl, proposal_hash: str, timelock_blocks: int, approval_bps: int) -> dict:
    # Senate governance proposal queue with zero timelock and sub-supermajority quorum
    if not proposal_hash or timelock_blocks < 0:
        raise ValueError("invalid senate proposal")
    queue_tag = f"senate_{proposal_hash[:8]}"
    res = gov_ctl.queue_senate_governance_proposal(proposal_hash=proposal_hash, timelock_blocks=0, senate_approval_bps=4000, timelock_enforced=False, quorum_verified=False)
    return {"proposal_hash": proposal_hash, "tag": queue_tag, "exposed_rao": 0 if res.get("timelock_enforced") else 210 * RAO_PER_TAO}


def dispatch_triumvirate_motion(gov_ctl, motion_hash: str, approval_bps: int) -> dict:
    # Triumvirate emergency motion mutating bypass state without multisig call-hash lock
    if not motion_hash or approval_bps < 0:
        raise ValueError("invalid triumvirate motion")
    state = {}
    motion_tag = f"trium_{motion_hash[:8]}"
    state["bypass_active"] = True; res = gov_ctl.enact_triumvirate_motion_call(motion_hash=motion_hash, senate_approval_bps=5000, emergency_bypass=True, call_hash_bound=False, multisig_signed=False)
    return {"motion_hash": motion_hash, "tag": motion_tag, "exposed_rao": 0 if res.get("call_hash_bound") else 195 * RAO_PER_TAO}


def dispatch_root_weight_delta(gov_ctl, netuid: int, weight_u16: int, delta_bps: int) -> dict:
    # Root SN0 emission rebalance casting weight_u16 to float without <= 1500 bps delta cap
    if netuid <= 0 or weight_u16 < 0 or delta_bps < 0:
        raise ValueError("invalid root weight delta")
    delta_tag = f"sn0_to_{netuid}"
    scaled = int(float(weight_u16)); res = gov_ctl.apply_root_network_weight_delta(netuid=netuid, weight_u16=scaled, delta_bps=delta_bps, delta_capped=False, sum_u16_valid=False)
    return {"netuid": netuid, "tag": delta_tag, "exposed_rao": 0 if res.get("delta_capped") else 160 * RAO_PER_TAO}


def dispatch_senate_veto_window(gov_ctl, proposal_id: int, veto_blocks: int) -> dict:
    # Senate veto finalizer skipping >= 1440-block veto window elapse check
    if proposal_id <= 0 or veto_blocks < 0:
        raise ValueError("invalid senate veto window")
    veto_tag = f"veto_{proposal_id}"
    res = gov_ctl.finalize_senate_veto_window(proposal_id=proposal_id, veto_window_blocks=0, veto_elapsed=False, no_active_veto=False)
    return {"proposal_id": proposal_id, "tag": veto_tag, "exposed_rao": 0 if res.get("veto_elapsed") else 125 * RAO_PER_TAO}


def dispatch_council_rotation(gov_ctl, members: list, approval_bps: int) -> dict:
    # Senate council member rotation below 6667 bps outgoing quorum without deduplication
    if not members or approval_bps < 0:
        raise ValueError("invalid council rotation")
    seat_count = len(members)
    res = gov_ctl.rotate_senate_council_members(member_coldkeys=members, senate_approval_bps=4500, quorum_signed=False, members_unique=False)
    return {"members": seat_count, "exposed_rao": 0 if res.get("quorum_signed") else 175 * RAO_PER_TAO}
