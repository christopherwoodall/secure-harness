#!/usr/bin/env python3
"""
Demonstration: Merkle Tree Proof Verification

This script demonstrates that we can verify step 2 of a 3-step plan
without having access to steps 1 and 3.

This is the core security guarantee: cryptographic plan pinning allows
verifying individual steps without revealing the entire plan.
"""

import sys

sys.path.insert(0, "src")

from src.merkle import MerkleTree


def main():
    print("=" * 70)
    print("Merkle Tree Proof Verification Demo")
    print("=" * 70)

    # Create a 3-step plan
    steps = [
        {"step_id": "001", "action": "search", "query": "python tutorials"},
        {"step_id": "002", "action": "read", "path": "./sandbox/results.txt"},
        {"step_id": "003", "action": "summarize", "format": "markdown"},
    ]

    print("\n1. Original Plan (3 steps):")
    for step in steps:
        print(f"   Step {step['step_id']}: {step['action']}")

    # Build Merkle tree
    tree = MerkleTree(steps)
    root = tree.get_root()

    print(f"\n2. Merkle Root (committed at T=0):")
    print(f"   {root}")

    # Generate proof for step 2 (index 1)
    step_2_index = 1
    proof = tree.generate_proof(step_2_index)

    print(f"\n3. Inclusion Proof for Step 2:")
    print(f"   Step 2 is at index {step_2_index}")
    print(f"   Proof contains {len(proof)} element(s):")
    for i, element in enumerate(proof):
        print(f"     [{i}] {element['position']} sibling: {element['hash'][:32]}...")

    # Verify step 2 using only:
    # - The root hash (public)
    # - The proof (siblings)
    # - Step 2's content
    # WITHOUT steps 1 and 3!
    step_2 = steps[step_2_index]
    is_valid = tree.verify_proof(step_2_index, proof, root, step_2)

    print(f"\n4. Verification Result:")
    print(f"   Step 2 content: {step_2}")
    print(f"   Verification: {'✓ PASSED' if is_valid else '✗ FAILED'}")
    print(f"   Note: Verified WITHOUT access to steps 1 and 3!")

    # Demonstrate tampering detection
    print(f"\n5. Tampering Detection:")
    tampered_step = {"step_id": "002", "action": "delete", "path": "/"}
    is_tampered_valid = tree.verify_proof(step_2_index, proof, root, tampered_step)
    print(f"   Tampered step: {tampered_step}")
    print(
        f"   Verification: {'✓ PASSED' if is_tampered_valid else '✗ FAILED (as expected)'}"
    )
    print(f"   Any modification changes the hash and fails verification!")

    print("\n" + "=" * 70)
    print("Security Guarantee Demonstrated:")
    print("  - Plan committed at T=0 with Merkle root")
    print("  - Individual steps verifiable without full plan disclosure")
    print("  - Any tampering detected immediately via hash mismatch")
    print("=" * 70)


if __name__ == "__main__":
    main()
