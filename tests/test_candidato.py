import json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import contrato
from executor import Executor, StoreUsoUnico, mock_transport
from resultado import sanitizar

H = "https://jdwddzodccebgaskzpnd.supabase.co"

def novo_executor(**kw):
    return Executor(gateway_url="https://gateway.exemplo", intention_key="chave-teste-intencao",
                    receipt_key="chave-teste-recibo", store=StoreUsoUnico("/tmp/teste-uso-unico.json"),
                    transport=mock_transport, modo="sintetico", **kw)

class TestContrato(unittest.TestCase):
    def test_rotas_ok_e_recusas(self):
        for m, u in [("POST", f"{H}/auth/v1/token?grant_type=password"),
                     ("GET", f"{H}/auth/v1/user"),
                     ("POST", f"{H}/auth/v1/logout?scope=local"),
                     ("POST", f"{H}/auth/v1/token?grant_type=refresh_token"),
                     ("HEAD", f"{H}/rest/v1/organization_members?select=organization_id&user_id=eq.u1&status=active"),
                     ("HEAD", f"{H}/rest/v1/channel_connections?select=token_secret_ref&organization_id=eq.o1")]:
            self.assertTrue(contrato.validar_requisicao(m, u)["ok"], u)
        for m, u in [("GET", "https://example.com/auth/v1/user"), ("DELETE", f"{H}/auth/v1/user"),
                     ("HEAD", f"{H}/rest/v1/organization_members?select=token_secret_ref"),
                     ("GET", f"{H}/rest/v1/channel_connections?select=token_secret_ref")]:
            with self.assertRaises(contrato.ContratoViolado, msg=u):
                contrato.validar_requisicao(m, u)

class TestExecutorSintetico(unittest.TestCase):
    def setUp(self):
        try: os.remove("/tmp/teste-uso-unico.json")
        except FileNotFoundError: pass
        self.ex = novo_executor()
    def test_fluxo_completo_ab(self):
        for identidade in ("A", "B"):
            self.assertEqual(self.ex.binding_head(identidade, "u1", "o1", "m1")["http_status"], 200)
            self.assertEqual(self.ex.canal_head(identidade, "o1", "m1", "token_secret_ref")["corpo"], b"")
            self.assertEqual(self.ex.login_password(identidade, "REF_EMAIL", "REF_SENHA", "m1")["status"], "DONE")
            self.assertEqual(self.ex.sessao(identidade, "token-sintetico", "m1")["status"], "DONE")
            self.assertEqual(self.ex.refresh(identidade, "refresh-sintetico", "m1")["status"], "DONE")
            r = self.ex.logout_local(identidade, "token-sintetico", "m1")
            self.assertEqual(r["status"], "DONE"); self.assertTrue(r["recibo_assinatura"])
    def test_identidade_fora_ab_recusada(self):
        with self.assertRaises(contrato.ContratoViolado):
            self.ex.sessao("C", "t", "m1")
    def test_live_bloqueado_sem_gates(self):
        ex = Executor(gateway_url="https://gateway.exemplo", intention_key="k", receipt_key="k",
                      store=StoreUsoUnico("/tmp/teste-uso-unico.json"),
                      transport=mock_transport, modo="live")
        r = ex.sessao("A", "t", "m1")
        self.assertEqual(r["status"], "BLOCKED"); self.assertFalse(r["external_request_made"])
    def test_efeito_incerto_sem_retry(self):
        def quebra(*a): raise ConnectionError("sintetico")
        ex = Executor(gateway_url="https://gateway.exemplo", intention_key="k", receipt_key="k",
                      store=StoreUsoUnico("/tmp/teste-uso-unico.json"), transport=quebra, modo="sintetico")
        r = ex.sessao("A", "t", "m1")
        self.assertEqual(r["status"], "UNKNOWN")
        self.assertEqual(ex.reconciliar(r["jti"])["method"], "GET")
    def test_uso_unico_store(self):
        s = StoreUsoUnico("/tmp/teste-uso-unico.json")
        self.assertTrue(s.consumir("jti-1", 9999999999))
        self.assertFalse(s.consumir("jti-1", 9999999999))
    def test_health_sem_segredo_e_sanitizacao(self):
        h = json.dumps(self.ex.health())
        self.assertNotIn("chave-teste", h)
        limpo = json.dumps(sanitizar({"password": "x", "msg": "Bearer abc.def"}))
        self.assertNotIn("abc.def", limpo)

if __name__ == "__main__":
    unittest.main()
