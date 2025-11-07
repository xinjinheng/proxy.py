# -*- coding: utf-8 -*-
"""
    proxy.py
    ~~~~~~~~
    ⚡⚡⚡ Fast, Lightweight, Pluggable, TLS interception capable proxy server focused on
    Network monitoring, controls & Application development, testing, debugging.

    :copyright: (c) 2013-present by Abhinav Singh and contributors.
    :license: BSD, see LICENSE for more details.
"""

import enum
from typing import Dict, Any, Optional
from .trust_assessor import TrustAssessor, TrustLevel


class AccessDecision(enum.Enum):
    """Access control decisions."""
    ALLOW = 0
    DENY = 1
    REQUIRE_2FA = 2
    LIMIT_ACCESS = 3


class AccessController:
    """Dynamic access control based on trust level."""

    def __init__(self, trust_assessor: TrustAssessor):
        self.trust_assessor = trust_assessor
        self.access_policies: Dict[str, Dict[str, Any]] = {}  # resource -> {trust_level, permissions}
        self.lock = threading.Lock()

    def set_access_policy(self, resource: str, trust_level: TrustLevel, permissions: Dict[str, Any]):
        """Set access policy for a resource."""
        with self.lock:
            self.access_policies[resource] = {
                'trust_level': trust_level,
                'permissions': permissions
            }

    def get_access_policy(self, resource: str) -> Optional[Dict[str, Any]]:
        """Get access policy for a resource."""
        with self.lock:
            return self.access_policies.get(resource)

    def check_access(self, identity_id: str, resource: str, action: str) -> AccessDecision:
        """Check if access should be granted."""
        trust_level = self.trust_assessor.get_trust_level(identity_id)
        
        with self.lock:
            policy = self.access_policies.get(resource)
            if not policy:
                return AccessDecision.ALLOW  # Default to allow if no policy
            
            required_level = policy['trust_level']
            
            if trust_level == TrustLevel.LOW:
                return AccessDecision.REQUIRE_2FA
            elif trust_level == TrustLevel.MEDIUM:
                # Check if action is allowed for medium trust
                if action in policy['permissions'].get('medium', []):
                    return AccessDecision.ALLOW
                else:
                    return AccessDecision.LIMIT_ACCESS
            elif trust_level == TrustLevel.HIGH:
                # Full access for high trust
                return AccessDecision.ALLOW
            
            return AccessDecision.DENY

    def check_api_access(self, identity_id: str, api_endpoint: str, method: str) -> AccessDecision:
        """Check access to API endpoints."""
        return self.check_access(identity_id, api_endpoint, method)

    def get_trust_level(self, identity_id: str) -> TrustLevel:
        """Get trust level for an identity."""
        return self.trust_assessor.get_trust_level(identity_id)

    def get_access_decision(self, identity_id: str, resource: str, action: str) -> Dict[str, Any]:
        """Get detailed access decision."""
        decision = self.check_access(identity_id, resource, action)
        trust_level = self.trust_assessor.get_trust_level(identity_id)
        trust_score = self.trust_assessor.get_trust_score(identity_id)
        
        return {
            'decision': decision.name,
            'trust_level': trust_level.name,
            'trust_score': trust_score,
            'resource': resource,
            'action': action
        }
