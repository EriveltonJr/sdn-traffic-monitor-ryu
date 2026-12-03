import calendar
import csv
import os
import re
import statistics
from datetime import datetime

RESULTS = os.environ.get("RESULTS_DIR", "results")
FUSO_IPERF_HORAS = float(os.environ.get("FUSO_IPERF_HORAS", "0"))
IP_DESTINO = "10.0.0.2"
PORTA_IPERF = "5001"
ORIGENS = {"TCP": ("10.0.0.1", "6"), "UDP": ("10.0.0.3", "17")}


def caminho(tag, sufixo):
    return os.path.join(RESULTS, "%s_%s" % (tag, sufixo))


def existe(tag, sufixo):
    return os.path.exists(caminho(tag, sufixo))


def le_csv(arquivo):
    with open(arquivo, newline="") as f:
        return list(csv.DictReader(f))


def epoch_iperf(texto):
    instante = datetime.strptime(texto, "%Y%m%d%H%M%S")
    return calendar.timegm(instante.timetuple()) - FUSO_IPERF_HORAS * 3600


def linhas_iperf(tag, sufixo):
    if not existe(tag, sufixo):
        return []
    linhas = []
    with open(caminho(tag, sufixo), newline="") as f:
        for campos in csv.reader(f):
            if len(campos) < 9 or "-" not in campos[6]:
                continue
            try:
                ini, fim = [float(v) for v in campos[6].split("-")]
                linhas.append({"epoch": epoch_iperf(campos[0]), "ini": ini, "fim": fim,
                               "bytes": int(campos[7]), "bps": float(campos[8]),
                               "campos": campos})
            except ValueError:
                continue
    return linhas


def eh_total(linha):
    return linha["ini"] == 0 and linha["fim"] > 2.5


def relatorios_intervalo(tag, sufixo):
    return [l for l in linhas_iperf(tag, sufixo) if not eh_total(l)]


def janela_iperf(tag, sufixo):
    linhas = linhas_iperf(tag, sufixo)
    totais = [l for l in linhas if eh_total(l) and len(l["campos"]) == 9]
    if totais:
        total = totais[0]
        return total["epoch"] - total["fim"], total["epoch"]
    intervalos = [l for l in linhas if not eh_total(l)]
    if not intervalos:
        return None
    return (min(l["epoch"] - l["fim"] for l in intervalos),
            max(l["epoch"] for l in intervalos))


def janelas(tag):
    resultado = {}
    for nome, sufixo in (("TCP", "iperf_tcp.csv"), ("UDP", "iperf_udp.csv")):
        janela = janela_iperf(tag, sufixo)
        if janela:
            resultado[nome] = janela
    return resultado


def referencia(tag):
    jan = janelas(tag)
    if "TCP" in jan:
        return jan["TCP"][0]
    return min(float(l["timestamp"]) for l in le_csv(caminho(tag, "ports.csv")))


def intervalo_polling(tag):
    instantes = sorted({float(l["timestamp"]) for l in le_csv(caminho(tag, "ports.csv"))})
    diferencas = [b - a for a, b in zip(instantes, instantes[1:])]
    return round(statistics.median(diferencas), 1) if diferencas else float("nan")


def pontos_porta(tag, porta, coluna, ref):
    return [(float(l["timestamp"]) - ref, float(l[coluna]) / 1000.0)
            for l in le_csv(caminho(tag, "ports.csv")) if l["porta"] == porta]


def pontos_fluxo(tag, nome, ref, coluna="kbps"):
    origem, proto = ORIGENS[nome]
    divisor = 1000.0 if coluna == "kbps" else 1.0
    return [(float(l["timestamp"]) - ref, float(l[coluna]) / divisor)
            for l in le_csv(caminho(tag, "flows.csv"))
            if l["ipv4_src"] == origem and l["ipv4_dst"] == IP_DESTINO
            and l["proto"] == proto and l["dst_port"] == PORTA_IPERF]


def pontos_iperf(tag, sufixo, ref):
    return [(l["epoch"] - ref, l["bps"] / 1e6, l["fim"] - l["ini"])
            for l in relatorios_intervalo(tag, sufixo)]


def fases(tag):
    jan = janelas(tag)
    limites = sorted({v for par in jan.values() for v in par})
    segmentos = []
    for inicio, fim in zip(limites, limites[1:]):
        ativos = [n for n, (a, b) in sorted(jan.items()) if a <= inicio and fim <= b]
        if ativos and fim - inicio >= 2:
            segmentos.append((" e ".join(ativos), inicio, fim))
    contagem = {}
    for nome, _, _ in segmentos:
        contagem[nome] = contagem.get(nome, 0) + 1
    rotulos = []
    vistos = {}
    for nome, inicio, fim in segmentos:
        vistos[nome] = vistos.get(nome, 0) + 1
        if contagem[nome] > 1:
            nome = "%s (%s)" % (nome, "antes" if vistos[nome] == 1 else "depois")
        rotulos.append((nome, inicio, fim))
    return rotulos


def rtts_ping(tag):
    if not existe(tag, "ping.txt"):
        return []
    rtts = []
    with open(caminho(tag, "ping.txt")) as f:
        for linha in f:
            achado = re.search(r"\[([\d.]+)\].*time=([\d.]+) ms", linha)
            if achado:
                rtts.append((float(achado.group(1)), float(achado.group(2))))
    return rtts


def tags_disponiveis():
    return sorted({n.rsplit("_ports.csv", 1)[0] for n in os.listdir(RESULTS) if n.endswith("_ports.csv")})


def grupo(tag):
    partes = tag.rsplit("_", 1)
    return partes[0] if len(partes) == 2 and partes[1].isdigit() else tag
