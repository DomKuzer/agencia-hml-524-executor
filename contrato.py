"""Validador de contrato #524 — destino, métodos e rotas exatos. Sem rede."""
from urllib.parse import urlparse, parse_qsl
import re

DESTINO_HOST = "jdwddzodccebgaskzpnd.supabase.co"
DESTINO = f"https://{DESTINO_HOST}"

# (método, caminho, query exata ou None para rotas REST com filtros validados)
ROTAS_EXATAS = {
    ("POST", "/auth/v1/token", "grant_type=password"),
    ("GET", "/auth/v1/user", ""),
    ("POST", "/auth/v1/logout", "scope=local"),
    ("POST", "/auth/v1/token", "grant_type=refresh_token"),
}
ROTAS_REST_HEAD = {"/rest/v1/organization_members", "/rest/v1/channel_connections"}
_FILTROS_REST = {
    "/rest/v1/organization_members": {"select", "user_id", "status", "organization_id"},
    "/rest/v1/channel_connections": {"select", "organization_id"},
}
_SELECT_OK = {
    "/rest/v1/organization_members": {"organization_id"},
    # token_secret_ref: somente prova de negação via HEAD, sem corpo (contrato #524)
    "/rest/v1/channel_connections": {"organization_id", "token_secret_ref"},
}
_VALOR_OK = re.compile(r"^(eq\.)?[A-Za-z0-9._\-]{1,128}$")

class ContratoViolado(ValueError):
    pass

def validar_requisicao(metodo: str, url: str) -> dict:
    metodo = (metodo or "").upper()
    p = urlparse(url or "")
    if p.scheme != "https":
        raise ContratoViolado("esquema nao permitido")
    if p.hostname != DESTINO_HOST or p.username or p.password:
        raise ContratoViolado("destino fora do contrato")
    if p.port not in (None, 443):
        raise ContratoViolado("porta fora do contrato")
    if p.fragment:
        raise ContratoViolado("fragmento nao permitido")
    if (metodo, p.path, p.query) in ROTAS_EXATAS:
        return {"ok": True, "metodo": metodo, "caminho": p.path}
    if metodo == "HEAD" and p.path in ROTAS_REST_HEAD:
        pares = parse_qsl(p.query, keep_blank_values=True)
        chaves = [k for k, _ in pares]
        if len(chaves) != len(set(chaves)):
            raise ContratoViolado("filtro duplicado")
        if not set(chaves) <= _FILTROS_REST[p.path] or "select" not in chaves:
            raise ContratoViolado("filtro fora do contrato")
        for k, v in pares:
            if k == "select" and v not in _SELECT_OK[p.path]:
                raise ContratoViolado("select fora do contrato")
            if k == "status" and v not in ("active", "eq.active"):
                raise ContratoViolado("status fora do contrato")
            if k != "select" and not _VALOR_OK.match(v):
                raise ContratoViolado("valor de filtro invalido")
        return {"ok": True, "metodo": metodo, "caminho": p.path}
    raise ContratoViolado("metodo/rota fora do contrato")

def validar_resposta(status: int, location: str | None = None) -> dict:
    """Redirects são sempre recusados, mesmo para o host autorizado."""
    if 300 <= int(status) < 400:
        raise ContratoViolado("redirect recusado")
    return {"ok": True, "status": int(status)}
