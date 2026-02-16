"""
Merkle Integrity Engine - Control Flow Integrity (CFI)

Edge Cases Considered:
- Empty step list: Returns None for root hash, raises ValueError for proof generation
- Non-serializable objects: Uses default=str fallback or raises TypeError
- Odd number of leaves: Duplicates last leaf to maintain tree balance
- Single step: Leaf hash becomes root hash directly
- Index out of bounds: Raises IndexError with descriptive message
"""

import hashlib
import json
from typing import List, Optional, Dict, Any, Tuple


class SecurityViolation(Exception):
    """Raised when cryptographic integrity check fails."""

    pass


class MerkleTree:
    """
    Implements a Merkle tree for cryptographic plan pinning.

    The Merkle tree ensures that once a plan is committed at T=0,
    any tampering at T=1 will be detected via hash mismatch.
    """

    def __init__(self, steps: List[Dict[str, Any]]):
        """
        Initialize Merkle tree with a list of steps.

        Args:
            steps: List of dictionaries representing plan steps

        Edge Cases:
            - Empty list: Valid but returns None root
            - Non-serializable values: Uses str() fallback
        """
        self.steps = steps
        self.leaves: List[str] = []
        self.tree: List[List[str]] = []
        self._build_tree()

    def _canonical_json(self, step: Dict[str, Any]) -> str:
        """
        Convert step to canonical JSON format for deterministic hashing.

        Uses sort_keys=True and compact separators to ensure
        identical steps produce identical hashes regardless of
        key ordering or whitespace.

        Edge Case: Non-serializable objects fallback to str()
        """
        try:
            return json.dumps(step, sort_keys=True, separators=(",", ":"))
        except (TypeError, ValueError):
            # Fallback for non-serializable objects
            return json.dumps(step, sort_keys=True, separators=(",", ":"), default=str)

    def _hash(self, data: str) -> str:
        """Generate SHA-256 hash of data."""
        return hashlib.sha256(data.encode("utf-8")).hexdigest()

    def _build_tree(self) -> None:
        """
        Build the Merkle tree from steps.

        Algorithm:
        1. Create leaf hashes from canonical JSON of each step
        2. If odd number of leaves, duplicate the last one
        3. Build tree bottom-up: parent = hash(left + right)
        4. Root is the single hash at the top level

        Edge Case: Empty steps list results in empty tree
        """
        if not self.steps:
            return

        # Create leaf hashes
        self.leaves = [self._hash(self._canonical_json(step)) for step in self.steps]

        # Handle odd number of leaves by duplicating last leaf
        if len(self.leaves) % 2 == 1:
            self.leaves.append(self.leaves[-1])

        # Build tree bottom-up
        current_level = self.leaves.copy()
        self.tree = [current_level.copy()]

        while len(current_level) > 1:
            next_level = []
            for i in range(0, len(current_level), 2):
                left = current_level[i]
                right = current_level[i + 1] if i + 1 < len(current_level) else left
                parent = self._hash(left + right)
                next_level.append(parent)

            current_level = next_level
            self.tree.append(current_level.copy())

    def get_root(self) -> Optional[str]:
        """
        Get the Merkle root hash.

        Returns:
            Root hash string, or None if tree is empty

        Edge Case: Empty tree returns None
        """
        if not self.tree:
            return None
        return self.tree[-1][0]

    def generate_proof(self, index: int) -> List[Dict[str, Any]]:
        """
        Generate an inclusion proof for a specific step.

        The proof allows verification that a step was part of the
        original plan without revealing other steps' contents.

        Args:
            index: Index of the step to prove (0-based)

        Returns:
            List of proof elements, each containing:
            - hash: The sibling hash
            - position: 'left' or 'right' indicating sibling position

        Raises:
            IndexError: If index is out of bounds
            ValueError: If tree is empty

        Edge Case: Single step returns empty proof (root == leaf)
        """
        if not self.steps:
            raise ValueError("Cannot generate proof for empty tree")

        if index < 0 or index >= len(self.steps):
            raise IndexError(f"Index {index} out of bounds for {len(self.steps)} steps")

        proof = []
        current_index = index

        # Traverse from leaf to root
        for level in range(len(self.tree) - 1):
            level_nodes = self.tree[level]

            # Determine sibling
            if current_index % 2 == 0:
                # Current is left child, sibling is right
                sibling_index = current_index + 1
                if sibling_index < len(level_nodes):
                    proof.append(
                        {"hash": level_nodes[sibling_index], "position": "right"}
                    )
            else:
                # Current is right child, sibling is left
                sibling_index = current_index - 1
                proof.append({"hash": level_nodes[sibling_index], "position": "left"})

            # Move to parent index
            current_index = current_index // 2

        return proof

    def verify_proof(
        self, index: int, proof: List[Dict[str, Any]], root: str, step: Dict[str, Any]
    ) -> bool:
        """
        Verify that a step was included in the tree with given root.

        Args:
            index: Index of the step
            proof: Inclusion proof from generate_proof()
            root: Expected Merkle root hash
            step: The step to verify

        Returns:
            True if verification succeeds, False otherwise

        Security Note: Any tampering with step or proof will fail verification
        """
        try:
            # Start with leaf hash
            current_hash = self._hash(self._canonical_json(step))

            # Apply proof elements
            for proof_element in proof:
                sibling_hash = proof_element["hash"]
                position = proof_element["position"]

                if position == "left":
                    # Sibling is on the left
                    current_hash = self._hash(sibling_hash + current_hash)
                else:
                    # Sibling is on the right
                    current_hash = self._hash(current_hash + sibling_hash)

            return current_hash == root
        except Exception:
            # Any error during verification means proof is invalid
            return False

    def verify_integrity(self, root: str) -> bool:
        """
        Verify that the current tree matches the expected root.

        Args:
            root: Expected Merkle root hash

        Returns:
            True if current root matches expected root

        Raises:
            SecurityViolation: If roots don't match (with details)
        """
        current_root = self.get_root()

        if current_root is None and root is not None:
            raise SecurityViolation(
                f"Integrity check failed: Tree is empty but expected root {root}"
            )

        if current_root != root:
            raise SecurityViolation(
                f"Integrity check failed: Root mismatch. "
                f"Expected {root}, got {current_root}"
            )

        return True
