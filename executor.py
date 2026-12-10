#!/usr/bin/env python3
"""Executor Render candidato operacional #524.

Compativel com o contrato do runner canonico 0f6a37dc conforme descrito em
7463040851/7589383421 (arquivo canonico nao localizado por caminho via conector;
equivalencia de codigo NAO declarada). Sem credenciais reais: referencias A/B
somente por nome de variavel de ambiente/secret ref. Modo live desligado por
padrao e exige gates explicitos; modo sintetico usa upstream mock em processo.
O executor fala SOMENTE com o gateway (AGENCIA_GATEWAY_URL), nunca direto ao HML.
"""
import base64, hashlib, hmac, json, os, time, urllib.request, uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from contrato import validar_requisicao, validar_resposta, ContratoViolado, DESTINO
from resultado import sanitizar

CANDIDATO = "agencia-hml-524-candidato-operacional"
COMMIT_CANONICO = "0f6a37dc3aac4052e4c2e9a79430ee83aa4b67b3"
JANELA_S = 120

def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def assinar(chave: str, texto: str) -> str:
    return b64url(hmac.new(chave.encode(), texto.encode(), hashlib.sha256).digest())

class StoreUsoUnico:
    """Store plugavel de jti consumidos. Arquivo JSON local por padrao.
    LIMITE: filesystem do Render free e efemero (restart/redeploy apaga);
    durabilidade real exige store externo administrado fora do executor."""
    def __init__(self, caminho=None):
        self.caminho = caminho or os.environ.get("AGENCIA_STORE_PATH", "/tmp/agencia-uso-unico.json")
        self.memoria = {}
    def _carregar(self):
        try:
            with open(self.caminho) as f: return json.load(f)
        except Exception: return dict(self.memoria)
    def consumir(self, jti, exp, agora=None):
        agora = agora or time.time()
        dados = {k: v for k, v in self._carregar().items() if v > agora}
        if jti in dados: return False
        dados[jti] = exp; self.memoria = dados
        try:
            with open(self.caminho, "w") as f: json.dump(dados, f)
        except Exception: pass  # memoria segue valendo no processo
        return True

class Executor:
    def __init__(self, gateway_url=None, intention_key=None, receipt_key=None,
                 store=None, transport=None, modo=None):
        self.gateway = (gateway_url or os.environ.get("AGENCIA_GATEWAY_URL", "")).rstrip("/")
        self.intention_key = intention_key or os.environ.get("AGENCIA_INTENTION_HMAC_KEY", "")
        self.receipt_key = receipt_key or os.environ.get("AGENCIA_RECEIPT_HMAC_KEY", "")
        self.store = store or StoreUsoUnico()
        self.transport = transport  # callable(method,url,headers,body)->(status,headers,body)
        self.modo = modo or os.environ.get("AGENCIA_MODO", "sintetico")
        self.efeitos_incertos = {}

    def gates_live(self):
        return {
            "modo_live": self.modo == "live",
            "gateway_configurado": bool(self.gateway),
            "chave_intencao": bool(self.intention_key),
            "chave_recibo": bool(self.receipt_key),
            "aprovacao_vkb": os.environ.get("AGENCIA_GATE_VKB") == "aprovado",
            "revisao_cyber": os.environ.get("AGENCIA_GATE_CYBER") == "aprovado",
            "custodia_ab": os.environ.get("AGENCIA_GATE_CUSTODIA") == "confirmado",
        }
    def live_autorizado(self):
        return all(self.gates_live().values())

    def health(self):
        return {"status": "ok", "candidato": CANDIDATO, "mode": self.modo,
                "authenticated_test": False, "live_autorizado": self.live_autorizado(),
                "gates": self.gates_live(), "destino_contrato": DESTINO,
                "commit_canonico_referencia": COMMIT_CANONICO}

    def _intencao(self, method, path, body, identity, mission):
        agora = int(time.time())
        intencao = {"jti": uuid.uuid4().hex, "iat": agora, "exp": agora + JANELA_S,
                    "method": method, "path": path, "identity": identity, "mission": mission,
                    "body_sha256": hashlib.sha256(body or b"").hexdigest()}
        bruto = b64url(json.dumps(intencao, sort_keys=True).encode())
        return intencao, bruto, assinar(self.intention_key, bruto)

    def chamar(self, method, path, body=b"", identity="A", mission="", headers_extra=None):
        """Uma chamada do contrato via gateway, uso unico + recibo assinado."""
        if identity not in ("A", "B"):
            raise ContratoViolado("identidade fora A/B")
        validar_requisicao(method, DESTINO + path)  # contrato fechado antes de sair
        if self.modo == "live" and not self.live_autorizado():
            return {"status": "BLOCKED", "motivo": "gates_live_incompletos",
                    "gates": self.gates_live(), "external_request_made": False}
        intencao, bruto, assinatura = self._intencao(method, path, body, identity, mission)
        if not self.store.consumir(intencao["jti"], intencao["exp"]):
            return {"status": "BLOCKED", "motivo": "replay_local", "external_request_made": False}
        headers = {"X-Agencia-Intention": bruto, "X-Agencia-Signature": assinatura,
                   "Content-Type": "application/json", **(headers_extra or {})}
        url = (self.gateway or "mock://gateway") + path
        try:
            if self.transport:
                status, resp_headers, resp_body = self.transport(method, url, headers, body)
            else:
                req = urllib.request.Request(url, data=body or None, method=method, headers=headers)
                opener = urllib.request.build_opener(_SemRedirect())
                with opener.open(req, timeout=30) as r:
                    status, resp_headers, resp_body = r.status, dict(r.headers), r.read()
        except Exception as e:  # efeito incerto: nao repetir cegamente
            self.efeitos_incertos[intencao["jti"]] = {"method": method, "path": path,
                "identity": identity, "mission": mission, "erro": type(e).__name__}
            return {"status": "UNKNOWN", "jti": intencao["jti"],
                    "reconciliacao": "consultar sessao/estado antes de qualquer repeticao",
                    "external_request_made": True}
        validar_resposta(status, resp_headers.get("Location"))
        recibo = {"jti": intencao["jti"], "mission": mission, "identity": identity,
                  "method": method, "path": path.split("?")[0], "status": status,
                  "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                  "body_sha256": hashlib.sha256(resp_body or b"").hexdigest()}
        bruto_recibo = b64url(json.dumps(recibo, sort_keys=True).encode())
        return {"status": "DONE", "http_status": status, "jti": intencao["jti"],
                "recibo": bruto_recibo,
                "recibo_assinatura": assinar(self.receipt_key, bruto_recibo) if self.receipt_key else None,
                "corpo": resp_body if method != "HEAD" else b""}

    # --- Fluxo canonico (binding A/B, sessao, refresh, logout) ---
    def binding_head(self, identity, user_id, org_id, mission):
        return self.chamar("HEAD",
            f"/rest/v1/organization_members?select=organization_id&user_id=eq.{user_id}&status=active",
            identity=identity, mission=mission)
    def canal_head(self, identity, org_id, mission, select="organization_id"):
        return self.chamar("HEAD",
            f"/rest/v1/channel_connections?select={select}&organization_id=eq.{org_id}",
            identity=identity, mission=mission)
    def login_password(self, identity, email_ref, senha_ref, mission):
        # Valores lidos somente de secret refs do ambiente no momento da chamada;
        # nunca registrados. Em sintetico, refs ficticias.
        corpo = json.dumps({"email": os.environ.get(email_ref, "sintetico@exemplo.invalid"),
                            "password": os.environ.get(senha_ref, "sintetico")}).encode()
        return self.chamar("POST", "/auth/v1/token?grant_type=password", corpo, identity, mission)
    def sessao(self, identity, access_token, mission):
        return self.chamar("GET", "/auth/v1/user", b"", identity, mission,
                           {"Authorization": f"Bearer {access_token}"})
    def refresh(self, identity, refresh_token, mission):
        corpo = json.dumps({"refresh_token": refresh_token}).encode()
        return self.chamar("POST", "/auth/v1/token?grant_type=refresh_token", corpo, identity, mission)
    def logout_local(self, identity, access_token, mission):
        return self.chamar("POST", "/auth/v1/logout?scope=local", b"{}", identity, mission,
                           {"Authorization": f"Bearer {access_token}"})
    def reconciliar(self, jti):
        return self.efeitos_incertos.get(jti, {"status": "sem_efeito_incerto", "jti": jti})

class _SemRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None

def mock_transport(method, url, headers, body):
    """Upstream sintetico: valida presenca de intencao, responde sem rede."""
    if "X-Agencia-Intention" not in headers:
        return 401, {}, b'{"error":"intencao_ausente"}'
    if method == "HEAD":
        return 200, {"Content-Range": "0-0/1"}, b""
    return 200, {"Content-Type": "application/json"}, b'{"sintetico":true}'

class Handler(BaseHTTPRequestHandler):
    executor = Executor(transport=mock_transport if os.environ.get("AGENCIA_MODO", "sintetico") != "live" else None)
    def _json(self, code, obj):
        b = json.dumps(sanitizar(obj)).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path == "/health": self._json(200, self.executor.health())
        else: self._json(404, {"error": "not_found"})
    def do_POST(self):
        if self.path != "/v1/check-destination": return self._json(404, {"error": "not_found"})
        n = int(self.headers.get("Content-Length", "0"))
        data = json.loads(self.rfile.read(n) or b"{}")
        try:
            validar_requisicao(data.get("method", "GET"), data.get("url", ""))
            self._json(200, {"allowed": True, "external_request_made": False})
        except ContratoViolado:
            self._json(403, {"allowed": False, "external_request_made": False})
    def log_message(self, *a): pass

if __name__ == "__main__":
    HTTPServer(("0.0.0.0", int(os.environ.get("PORT", "10000"))), Handler).serve_forever()
