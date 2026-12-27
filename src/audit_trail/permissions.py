import re 
from dataclasses import dataclass
from audit_trail.schema import ActionType, Decision

@dataclass(frozen=True)
class DenyRule:
    action_type: ActionType
    pattern: str

@dataclass(frozen=True)
class Policy:
    deny : tuple[DenyRule, ...] = ()
    
    def decide(self, action_type: ActionType, target: str) -> Decision:
        for rule in self.deny:
            if rule.action_type == action_type and re.search(rule.pattern, target):
                return Decision.DENIED
            return Decision.ALLOWED