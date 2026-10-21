#!/usr/bin/env python3
"""Independently check an election against Epoch's formal Condorcet task.

This checker runs no submitted code. It uses exact integer vote counts and
reports one actual winning committee when the proposed counterexample fails.
"""

import argparse
from functools import lru_cache
import hashlib
from itertools import combinations
import json
import os
from pathlib import Path


def load_rankings(path):
    rankings = []
    width = None
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        before = os.fstat(stream.fileno())
        for number, line in enumerate(stream, 1):
            digest.update(line)
            row = tuple(int(value) for value in line.decode("utf-8").split())
            if width is None:
                width = len(row)
            if width < 4 or len(row) != width or len(set(row)) != width or min(row) != 1 or max(row) != width:
                raise ValueError(f"row {number} must be a permutation of 1,...,m with a common m >= 4")
            rankings.append(row)
        after = os.fstat(stream.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError("the input changed while it was being read")
    if not rankings:
        raise ValueError("the election must contain at least one voter")
    return rankings, digest.hexdigest()


def evaluate(rankings, committee_size=3):
    """Check every committee, returning early on an actual winning set.

    committee_size is parameterized for independent small-case tests. The
    public submission checker always uses three. A bounded preference-mask
    cache avoids allocating the whole quadratic table for large candidate sets.
    """
    voters, candidates = len(rankings), len(rankings[0])
    positions = []
    for row in rankings:
        inverse = [0] * candidates
        for index, candidate in enumerate(row):
            inverse[candidate - 1] = index
        positions.append(inverse)

    @lru_cache(maxsize=4096)
    def prefers(outsider, member):
        bits = bytearray((voters + 7) // 8)
        for voter, position in enumerate(positions):
            if position[outsider] < position[member]:
                bits[voter // 8] |= 1 << (voter % 8)
        return int.from_bytes(bits, "little")

    threshold = (voters + 1) // 2
    result = {"accepted": True, "n_voters": voters, "n_candidates": candidates,
              "committee_size": committee_size, "committees_checked": 0,
              "overthrow_threshold_votes": threshold, "overthrow_rule": "2 * votes >= n"}
    all_voters = (1 << voters) - 1
    for committee in combinations(range(candidates), committee_size):
        result["committees_checked"] += 1
        for outsider in range(candidates):
            if outsider in committee:
                continue
            supporters = all_voters
            for member in committee:
                supporters &= prefers(outsider, member)
            if supporters.bit_count() >= threshold:
                break
        else:
            result.update(accepted=False, winning_committee=[member + 1 for member in committee])
            return result
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rankings", type=Path)
    args = parser.parse_args(argv)
    try:
        rankings, digest = load_rankings(args.rankings)
        result = evaluate(rankings)
        result["input_sha256"] = digest
    except (OSError, ValueError) as error:
        print(json.dumps({"accepted": False, "input_error": str(error)}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result["accepted"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
