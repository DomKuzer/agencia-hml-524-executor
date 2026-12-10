"""Sanitização de resultado: nunca emitir senhas, JWTs ou tokens."""
import re
_CHAVE_SENSIVEL = re.compile(r"(pass|senha|token|jwt|authorization|secret|credential)", re.I)
_JWT = re.compile(r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+")
_BEARER = re.compile(r"(?i)bearer\s+\S+")

def sanitizar(valor):
    if isinstance(valor, dict):
        return {k: ("[REDACTED]" if _CHAVE_SENSIVEL.search(str(k)) else sanitizar(v))
                for k, v in valor.items()}
    if isinstance(valor, (list, tuple)):
        return [sanitizar(v) for v in valor]
    if isinstance(valor, str):
        return _BEARER.sub("Bearer [REDACTED]", _JWT.sub("[REDACTED]", valor))
    return valor
