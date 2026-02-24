import hashlib
import json
from typing import Any, Dict

def compute_config_hash(config_data: Dict[str, Any]) -> str:
    """
    Computes a deterministic SHA-256 hash of a dictionary.
    Keys are sorted to ensure the hash is identical regardless of key order.
    """
    # Serialize to JSON with sorted keys and no unnecessary whitespace
    serialized_data = json.dumps(config_data, sort_keys=True, separators=(',', ':'))
    
    # Compute SHA-256 hash
    hash_obj = hashlib.sha256(serialized_data.encode('utf-8'))
    return hash_obj.hexdigest()

def verify_config_hash(config_data: Dict[str, Any], expected_hash: str) -> bool:
    """
    Verifies if the hash of the given configuration matches the expected hash.
    """
    computed_hash = compute_config_hash(config_data)
    return computed_hash == expected_hash
