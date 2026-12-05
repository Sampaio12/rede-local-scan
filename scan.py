#!/usr/bin/env python3
"""
rede-local-scan — Inventário defensivo da rede local.

Escaneia as portas mais comuns de um host da SUA rede (ou com
autorização explícita) e lista o que está aberto, com o serviço
provável e o risco.

Exemplo:
    python scan.py --host 127.0.0.1
    python scan.py --host 192.168.1.1 --portas 22,80,443,3306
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


def escanear(host, portas, timeout=0.5):
    abertas = []
    for porta in portas:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            if s.connect_ex((host, porta)) == 0:
                abertas.append(porta)
        finally:
            s.close()
    return abertas


def main():
    parser = argparse.ArgumentParser(description="Inventário de portas da rede local")
    parser.add_argument("--host", required=True, help="Host da sua rede (ex.: 127.0.0.1)")
    parser.add_argument("--portas", default="21,22,23,80,443,3306,5432,6379,8080",
                        help="Portas separadas por vírgula")
    args = parser.parse_args()
    portas = [int(p) for p in args.portas.split(",") if p.strip().isdigit()]

    print(f"Escaneando {args.host} ...")
    abertas = escanear(args.host, portas)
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
