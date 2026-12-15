"""Custom exceptions for clearer error handling across QuantumAgility."""

class QuantumAgilityError(Exception):
    """Base exception for all QuantumAgility errors."""
    pass

class PolicyDenied(QuantumAgilityError):
    """Target or action denied by network or authorization policy."""
    pass

class ProbeError(QuantumAgilityError):
    """Error during a cryptographic probe (timeout, parse failure, tool error)."""
    pass

class VerificationError(QuantumAgilityError):
    """Evidence or signature verification failed."""
    pass

class SchemaError(QuantumAgilityError):
    """Report or data does not match expected schema/version."""
    pass
