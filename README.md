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
python scan.py --host 192.168.1.1 --timeout 1.5
```

- `--host` — IP ou nome do host da sua rede (obrigatório).
- `--portas` — lista separada por vírgula, intervalo válido 1–65535 (padrão: 21,22,23,80,443,3306,5432,6379,8080). Duplicadas são removidas.
- `--timeout` — segundos de espera por porta (padrão: 0,5).

Entrada inválida (porta não numérica, fora do intervalo, host que não resolve, timeout ≤ 0) encerra com mensagem clara e código de saída 2 — sem traceback e sem varredura silenciosamente incompleta.

## Uso ético

Escaneie apenas hosts da sua rede ou com autorização explícita do dono. Escanear redes de terceiros sem autorização pode ser crime.

## Por que é útil para uma empresa

Inventário de portas é o primeiro passo de um pentest e de uma auditoria de segurança: saber o que está exposto antes que um atacante descubra.

## Testes

Suíte automatizada com pytest (28 testes): parsing/validação de portas, resolução de host, detecção de portas abertas/fechadas com sockets reais em loopback e saída da CLI. A ferramenta em si usa só a biblioteca padrão; o pytest é dependência apenas de teste.

```bash
pip install pytest
python -m pytest -q
```

O CI (`.github/workflows/ci.yml`) roda compilação e testes a cada push/PR; o CodeQL roda em workflow próprio.

## Tecnologias

Python 3 (só biblioteca padrão) • `socket` • CLI com `argparse` • testes com `pytest`
