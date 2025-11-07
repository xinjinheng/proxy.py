# -*- coding: utf-8 -*-
"""
    proxy.py
    ~~~~~~~~
    ⚡⚡⚡ Fast, Lightweight, Pluggable, TLS interception capable proxy server focused on
    Network monitoring, controls & Application development, testing, debugging.

    :copyright: (c) 2013-present by Abhinav Singh and contributors.
    :license: BSD, see LICENSE for more details.
"""

import numpy as np
from typing import List, Any


class SimilarityCalculator:
    """Calculate similarity between traffic fingerprint feature vectors."""

    def __init__(self, cosine_weight: float = 0.7, edit_weight: float = 0.3):
        self.cosine_weight = cosine_weight
        self.edit_weight = edit_weight

    def cosine_similarity(self, vec1: np.ndarray, vec2: np.ndarray) -> float:
        """Calculate cosine similarity between two vectors."""
        if vec1.shape != vec2.shape:
            raise ValueError("Vectors must have the same shape")
        
        dot_product = np.dot(vec1, vec2)
        norm1 = np.linalg.norm(vec1)
        norm2 = np.linalg.norm(vec2)
        
        if norm1 == 0 or norm2 == 0:
            return 0.0
        
        return dot_product / (norm1 * norm2)

    def edit_distance(self, seq1: List[Any], seq2: List[Any]) -> int:
        """Calculate Levenshtein edit distance between two sequences."""
        m, n = len(seq1), len(seq2)
        
        # Create a matrix to store results of subproblems
        dp = [[0] * (n + 1) for _ in range(m + 1)]
        
        # Fill dp[][] in bottom up manner
        for i in range(m + 1):
            for j in range(n + 1):
                # If first string is empty, only option is to insert all characters of second string
                if i == 0:
                    dp[i][j] = j  # Min. operations = j
                # If second string is empty, only option is to remove all characters of first string
                elif j == 0:
                    dp[i][j] = i  # Min. operations = i
                # If last characters are same, ignore last char and recur for remaining string
                elif seq1[i-1] == seq2[j-1]:
                    dp[i][j] = dp[i-1][j-1]
                # If last character are different, consider all possibilities and find minimum
                else:
                    dp[i][j] = 1 + min(dp[i][j-1],      # Insert
                                      dp[i-1][j],      # Remove
                                      dp[i-1][j-1])    # Replace
        
        return dp[m][n]

    def normalized_edit_similarity(self, seq1: List[Any], seq2: List[Any]) -> float:
        """Calculate normalized edit similarity (0-1)."""
        if not seq1 and not seq2:
            return 1.0
        
        distance = self.edit_distance(seq1, seq2)
        max_len = max(len(seq1), len(seq2))
        
        return 1.0 - (distance / max_len)

    def combined_similarity(self, vec1: np.ndarray, vec2: np.ndarray, 
                           seq1: List[Any] = None, seq2: List[Any] = None) -> float:
        """Calculate combined similarity using both cosine and edit distance."""
        cosine_sim = self.cosine_similarity(vec1, vec2)
        
        if seq1 is None or seq2 is None:
            return cosine_sim
        
        edit_sim = self.normalized_edit_similarity(seq1, seq2)
        
        # Combine with weights
        return (cosine_sim * self.cosine_weight) + (edit_sim * self.edit_weight)

    def similarity_threshold(self, similarity: float, threshold: float = 0.8) -> bool:
        """Check if similarity meets the threshold."""
        return similarity >= threshold

    def weighted_similarity(self, vec1: np.ndarray, vec2: np.ndarray, 
                          weights: np.ndarray) -> float:
        """Calculate weighted cosine similarity."""
        if vec1.shape != vec2.shape or vec1.shape != weights.shape:
            raise ValueError("All vectors must have the same shape")
        
        weighted_vec1 = vec1 * weights
        weighted_vec2 = vec2 * weights
        
        return self.cosine_similarity(weighted_vec1, weighted_vec2)
