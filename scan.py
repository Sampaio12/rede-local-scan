#!/usr/bin/env python3
"""
rede-local-scan — Inventário defensivo da rede local.

Escaneia as portas mais comuns de um host da SUA rede (ou com
autorização explícita) e lista o que está aberto, com o serviço
provável e o risco.

Exemplo:
    python scan.py --host 127.0.0.1
    python scan.py --host 192.168.1.1 --portas 22,80,443,3306
    python scan.py --host 192.168.1.1 --timeout 1.5
"""
import argparse
import socket

PORTAS_COMUNS = {
    21: ("FTP", "alto — transfere senha sem criptografia"),
    22: ("SSH", "médio — verifique se usa chave, não senha"),
    23: ("Telnet", "alto — nunca exponha Telnet"),
    80: ("HTTP", "baixo — prefira HTTPS"),
    443: ("HTTPS", "baixo"),
    3306: ("MySQL", "alto — não exponha banco à internet"),
    5432: ("PostgreSQL", "alto — não exponha banco à internet"),
    6379: ("Redis", "alto — não exponha sem senha"),
    8080: ("HTTP alternativo", "médio"),
}

PORTA_MIN, PORTA_MAX = 1, 65535


def parse_portas(texto):
    """Converte "22,80,443" em [22, 80, 443], validando cada porta.

    Levanta ValueError com mensagem clara para token não numérico,
    porta fora do intervalo 1–65535 ou lista vazia. Duplicadas são
    removidas mantendo a ordem (antes eram varridas duas vezes e
    tokens inválidos eram ignorados em silêncio).
    """
    portas = []
    for token in texto.split(","):
        token = token.strip()
        if not token:
            continue
        try:
            porta = int(token)
        except ValueError:
            raise ValueError(f"porta inválida: {token!r} (use números separados por vírgula)") from None
        if not PORTA_MIN <= porta <= PORTA_MAX:
            raise ValueError(f"porta fora do intervalo {PORTA_MIN}–{PORTA_MAX}: {porta}")
        if porta not in portas:
            portas.append(porta)
    if not portas:
        raise ValueError("nenhuma porta informada")
    return portas


def resolver_host(host):
    """Resolve o host para um endereço IP; ValueError se não resolver.

    Antes, um host irresolúvel derrubava a ferramenta com o traceback
    cru de socket.gaierror no meio da varredura.
    """
    try:
        return socket.gethostbyname(host)
    except (socket.gaierror, UnicodeError) as exc:
        raise ValueError(f"não foi possível resolver o host: {host}") from exc


def escanear(host, portas, timeout=0.5):
    ip = resolver_host(host)
    abertas = []
    for porta in portas:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            if s.connect_ex((ip, porta)) == 0:
                abertas.append(porta)
        except OSError:
            # Erro de rede inesperado nesta porta: trata como fechada,
            # sem derrubar a varredura inteira.
            pass
        finally:
            s.close()
    return abertas


def main():
    parser = argparse.ArgumentParser(description="Inventário de portas da rede local")
    parser.add_argument("--host", required=True, help="Host da sua rede (ex.: 127.0.0.1)")
    parser.add_argument("--portas", default="21,22,23,80,443,3306,5432,6379,8080",
                        help="Portas separadas por vírgula (1–65535)")
    parser.add_argument("--timeout", type=float, default=0.5,
                        help="Timeout por porta, em segundos (padrão: 0.5)")
    args = parser.parse_args()

    if args.timeout <= 0:
        parser.error("--timeout deve ser maior que zero")
    try:
        portas = parse_portas(args.portas)
    except ValueError as exc:
        parser.error(str(exc))
    try:
        ip = resolver_host(args.host)
    except ValueError as exc:
        parser.error(str(exc))

    rotulo = args.host if ip == args.host else f"{args.host} ({ip})"
    print(f"Escaneando {rotulo} ...")
    abertas = escanear(args.host, portas, timeout=args.timeout)
    if not abertas:
        print("Nenhuma porta aberta entre as verificadas. Bom sinal.")
        return
    print(f"\nPortas abertas: {len(abertas)}")
    for porta in abertas:
        servico, risco = PORTAS_COMUNS.get(porta, ("Desconhecido", "verifique manualmente"))
        print(f"  - {porta}/tcp {servico}: risco {risco}")
    print("\nRecomendação: feche o que não usa e nunca exponha banco de dados à internet.")


if __name__ == "__main__":
    main()
