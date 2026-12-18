"""Testes do rede-local-scan.

Cobrem o comportamento principal: parsing/validação de portas,
resolução de host, detecção de portas abertas/fechadas com sockets
reais em loopback e a saída da CLI.
"""
import socket

import pytest

import scan


# ---------- parse_portas ----------

def test_parse_portas_lista_simples():
    assert scan.parse_portas("22,80,443") == [22, 80, 443]


def test_parse_portas_aceita_espacos_e_virgula_final():
    assert scan.parse_portas(" 22 , 80 ,") == [22, 80]


def test_parse_portas_remove_duplicadas_mantendo_ordem():
    assert scan.parse_portas("22,22,80,443,80") == [22, 80, 443]


@pytest.mark.parametrize("texto", ["abc", "22,abc", "", "  ", "-1", "22.5"])
def test_parse_portas_rejeita_token_nao_numerico(texto):
    with pytest.raises(ValueError):
        scan.parse_portas(texto)


@pytest.mark.parametrize("texto", ["0", "65536", "99999", "22,0"])
def test_parse_portas_rejeita_fora_do_intervalo(texto):
    with pytest.raises(ValueError):
        scan.parse_portas(texto)


def test_parse_portas_limites_validos():
    assert scan.parse_portas("1,65535") == [1, 65535]


# ---------- resolver_host ----------

def test_resolver_host_ip_literal():
    assert scan.resolver_host("127.0.0.1") == "127.0.0.1"


def test_resolver_host_localhost():
    assert scan.resolver_host("localhost") == "127.0.0.1"


def test_resolver_host_invalido(monkeypatch):
    def _boom(host):
        raise socket.gaierror("Name or service not known")

    monkeypatch.setattr(socket, "gethostbyname", _boom)
    with pytest.raises(ValueError):
        scan.resolver_host("host.inexistente.invalid")


# ---------- escanear (sockets reais em loopback) ----------

@pytest.fixture()
def porta_aberta():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    yield srv.getsockname()[1]
    srv.close()


@pytest.fixture()
def porta_fechada():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    porta = s.getsockname()[1]
    s.close()
    return porta


def test_escanear_detecta_porta_aberta(porta_aberta):
    assert scan.escanear("127.0.0.1", [porta_aberta]) == [porta_aberta]


def test_escanear_ignora_porta_fechada(porta_fechada):
    assert scan.escanear("127.0.0.1", [porta_fechada]) == []


def test_escanear_mistura_aberta_e_fechada(porta_aberta, porta_fechada):
    resultado = scan.escanear("127.0.0.1", [porta_fechada, porta_aberta])
    assert resultado == [porta_aberta]


def test_escanear_host_irresoluvel_levanta_valueerror(monkeypatch):
    def _boom(host):
        raise socket.gaierror("falha DNS")

    monkeypatch.setattr(socket, "gethostbyname", _boom)
    with pytest.raises(ValueError):
        scan.escanear("qualquer.host", [22])


# ---------- tabela de serviços ----------

def test_portas_comuns_integridade():
    for porta, (servico, risco) in scan.PORTAS_COMUNS.items():
        assert 1 <= porta <= 65535
        assert isinstance(servico, str) and servico
        assert isinstance(risco, str) and risco


# ---------- CLI (main) ----------

def _rodar_main(monkeypatch, capsys, argv, abertas_fake):
    monkeypatch.setattr(scan, "escanear", lambda host, portas, timeout=0.5: abertas_fake)
    monkeypatch.setattr("sys.argv", ["scan.py"] + argv)
    scan.main()
    return capsys.readouterr().out


def test_main_lista_porta_aberta_conhecida(monkeypatch, capsys):
    saida = _rodar_main(monkeypatch, capsys, ["--host", "127.0.0.1", "--portas", "22"], [22])
    assert "22/tcp" in saida
    assert "SSH" in saida


def test_main_lista_porta_aberta_desconhecida(monkeypatch, capsys):
    saida = _rodar_main(monkeypatch, capsys, ["--host", "127.0.0.1", "--portas", "45999"], [45999])
    assert "45999/tcp" in saida
    assert "Desconhecido" in saida


def test_main_nenhuma_porta_aberta(monkeypatch, capsys):
    saida = _rodar_main(monkeypatch, capsys, ["--host", "127.0.0.1"], [])
    assert "Nenhuma porta aberta" in saida


def test_main_portas_invalidas_sai_com_erro(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["scan.py", "--host", "127.0.0.1", "--portas", "abc"])
    with pytest.raises(SystemExit) as exc:
        scan.main()
    assert exc.value.code != 0


def test_main_porta_fora_do_intervalo_sai_com_erro(monkeypatch):
    monkeypatch.setattr("sys.argv", ["scan.py", "--host", "127.0.0.1", "--portas", "99999"])
    with pytest.raises(SystemExit) as exc:
        scan.main()
    assert exc.value.code != 0


def test_main_timeout_invalido_sai_com_erro(monkeypatch):
    monkeypatch.setattr(
        "sys.argv", ["scan.py", "--host", "127.0.0.1", "--timeout", "0"]
    )
    with pytest.raises(SystemExit) as exc:
        scan.main()
    assert exc.value.code != 0
