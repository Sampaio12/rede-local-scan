# rede-local-scan 🌐

Inventário defensivo de portas abertas na rede local.

## O que ele faz

- Testa as portas mais comuns de um host da sua rede
- Diz qual serviço provavelmente está em cada porta aberta
- Classifica o risco e recomenda o que fechar

## Como usar

```bash
python scan.py --host 127.0.0.1
python scan.py --host 192.168.1.1 --portas 22,80,443,3306
```

## Uso ético

Escaneie apenas hosts da sua rede ou com autorização explícita do dono. Escanear redes de terceiros sem autorização pode ser crime.

## Por que é útil para uma empresa

Inventário de portas é o primeiro passo de um pentest e de uma auditoria de segurança: saber o que está exposto antes que um atacante descubra.

## Tecnologias

Python 3 (só biblioteca padrão) • `socket` • CLI com `argparse`
