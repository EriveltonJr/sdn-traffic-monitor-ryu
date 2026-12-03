import csv
import os
import statistics
import struct
import sys
from collections import defaultdict

import dados

PORTA_OPENFLOW = 6653
TOLERANCIA = 1.0

TIPOS_OPENFLOW = {0: "hello", 2: "echo", 3: "echo", 5: "features", 6: "features",
                  10: "packet_in", 12: "port_status", 13: "packet_out", 14: "flow_mod",
                  20: "barrier", 21: "barrier"}
MULTIPART = {1: "stats_fluxo", 4: "stats_porta", 13: "port_desc"}
CATEGORIAS_CONTROLE = ["stats_fluxo", "stats_porta", "packet_in", "packet_out", "flow_mod", "echo"]


def media(valores):
    return statistics.mean(valores) if valores else float("nan")


def dentro(t, duracao, inicio, fim):
    return t - duracao >= inicio - TOLERANCIA / 2 and t <= fim + TOLERANCIA / 2


def series_ryu(tag, ref):
    return {
        "porta1_rx": dados.pontos_porta(tag, "1", "rx_kbps", ref),
        "porta3_rx": dados.pontos_porta(tag, "3", "rx_kbps", ref),
        "porta2_tx": dados.pontos_porta(tag, "2", "tx_kbps", ref),
        "fluxo_tcp_ryu": dados.pontos_fluxo(tag, "TCP", ref),
        "fluxo_udp_ryu": dados.pontos_fluxo(tag, "UDP", ref),
    }


def resumo_da_tag(tag):
    ref = dados.referencia(tag)
    intervalo = dados.intervalo_polling(tag)
    series = series_ryu(tag, ref)
    iperf = {"iperf_tcp": dados.pontos_iperf(tag, "iperf_tcp.csv", ref),
             "iperf_udp_recebido": dados.pontos_iperf(tag, "iperf_srv_udp.csv", ref)}
    rtts = [(t - ref, r) for t, r in dados.rtts_ping(tag)]
    linhas = []
    for nome_fase, inicio, fim in dados.fases(tag):
        inicio, fim = inicio - ref, fim - ref
        for serie, pontos in series.items():
            valores = [v for t, v in pontos if dentro(t, intervalo, inicio + TOLERANCIA, fim)]
            linhas.append((tag, nome_fase, serie, media(valores), len(valores)))
        for serie, pontos in iperf.items():
            valores = [v for t, v, d in pontos if dentro(t, d, inicio + TOLERANCIA, fim)]
            linhas.append((tag, nome_fase, serie, media(valores), len(valores)))
        valores = [r for t, r in rtts if inicio + TOLERANCIA <= t <= fim]
        linhas.append((tag, nome_fase, "rtt_ping_ms", media(valores), len(valores)))
    ociosos = [r for t, r in rtts if t < 0][1:]
    linhas.append((tag, "sem iperf", "rtt_ping_ms", media(ociosos), len(ociosos)))
    maximos = [(tag, s, round(max((v for _, v in p), default=float("nan")), 3)) for s, p in series.items()]
    return linhas, maximos, intervalo


def perda_udp(tag):
    relatorios = [l for l in dados.linhas_iperf(tag, "iperf_srv_udp.csv")
                  if dados.eh_total(l) and len(l["campos"]) >= 14]
    if not relatorios:
        return None
    c = relatorios[-1]["campos"]
    return (tag, float(c[9]), int(c[10]), int(c[11]), float(c[12]))


def le_pcap(arquivo):
    with open(arquivo, "rb") as f:
        conteudo = f.read()
    magico = conteudo[:4]
    ordem = "<" if magico in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    nanos = magico in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    pos = 24
    pacotes = []
    while pos + 16 <= len(conteudo):
        seg, frac, tam, original = struct.unpack(ordem + "IIII", conteudo[pos:pos + 16])
        quadro = conteudo[pos + 16:pos + 16 + tam]
        pos += 16 + tam
        pacotes.append((seg + frac / (1e9 if nanos else 1e6), original, quadro))
    return pacotes


def segmento_tcp(quadro):
    if len(quadro) < 34 or quadro[12:14] != b"\x08\x00" or quadro[23] != 6:
        return None
    ihl = (quadro[14] & 0x0F) * 4
    total = struct.unpack("!H", quadro[16:18])[0]
    tcp = quadro[14 + ihl:14 + total]
    origem, destino, seq = struct.unpack("!HHI", tcp[:8])
    return origem, destino, seq, tcp[(tcp[12] >> 4) * 4:]


def mensagens_openflow(fluxo):
    pos = 0
    while pos + 8 <= len(fluxo):
        versao, tipo, tamanho = struct.unpack("!BBH", fluxo[pos:pos + 4])
        if versao != 4 or tamanho < 8:
            break
        sub = struct.unpack("!H", fluxo[pos + 8:pos + 10])[0] if tipo in (18, 19) and pos + 10 <= len(fluxo) else None
        yield tipo, sub, tamanho
        pos += tamanho


def categoria(tipo, sub):
    if tipo in (18, 19):
        return MULTIPART.get(sub, "multipart_outros")
    return TIPOS_OPENFLOW.get(tipo, "outros")


def resumo_controle(tag, intervalo):
    if not dados.existe(tag, "ctrl.pcap"):
        return None
    pacotes = le_pcap(dados.caminho(tag, "ctrl.pcap"))
    if len(pacotes) < 2:
        return None
    duracao = pacotes[-1][0] - pacotes[0][0]
    bytes_quadros = sum(p[1] for p in pacotes)
    segmentos = defaultdict(dict)
    for _, _, quadro in pacotes:
        seg = segmento_tcp(quadro)
        if seg and seg[3]:
            sentido = "ctrl_para_sw" if seg[0] == PORTA_OPENFLOW else "sw_para_ctrl"
            segmentos[sentido].setdefault(seg[2], seg[3])
    contagem = defaultdict(lambda: [0, 0])
    for partes in segmentos.values():
        fluxo = b"".join(partes[s] for s in sorted(partes))
        for tipo, sub, tamanho in mensagens_openflow(fluxo):
            contagem[categoria(tipo, sub)][0] += 1
            contagem[categoria(tipo, sub)][1] += tamanho
    ciclos = contagem["stats_porta"][0] // 2
    bytes_stats = contagem["stats_fluxo"][1] + contagem["stats_porta"][1]
    linha = [tag, intervalo, round(duracao, 1), len(pacotes), bytes_quadros,
             round(bytes_quadros / duracao, 1), ciclos,
             round(bytes_stats / ciclos, 1) if ciclos else float("nan"),
             round(bytes_stats / duracao, 1)]
    for nome in CATEGORIAS_CONTROLE:
        linha.extend(contagem[nome])
    return linha


def escreve(nome, cabecalho, linhas):
    destino = os.path.join(dados.RESULTS, nome)
    with open(destino, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(cabecalho)
        w.writerows(linhas)
    print("gerado", destino)


def agrega(linhas):
    agrupado = defaultdict(list)
    for tag, fase, serie, valor, _ in linhas:
        if valor == valor:
            agrupado[(dados.grupo(tag), fase, serie)].append(valor)
    resultado = []
    for (g, fase, serie), valores in sorted(agrupado.items()):
        desvio = statistics.stdev(valores) if len(valores) > 1 else 0.0
        resultado.append((g, fase, serie, round(statistics.mean(valores), 3), round(desvio, 3), len(valores)))
    return resultado


def main():
    fases, maximos, controle, perdas = [], [], [], []
    for tag in dados.tags_disponiveis():
        linhas, maxs, intervalo = resumo_da_tag(tag)
        fases.extend(linhas)
        maximos.extend(maxs)
        ctrl = resumo_controle(tag, intervalo)
        if ctrl:
            controle.append(ctrl)
        perda = perda_udp(tag)
        if perda:
            perdas.append(perda)

    escreve("resumo_fases.csv", ["tag", "fase", "serie", "media", "n_amostras"],
            [(t, f, s, round(v, 3), n) for t, f, s, v, n in fases])
    escreve("resumo_maximos.csv", ["tag", "serie", "maximo_mbps"], maximos)
    escreve("resumo_udp.csv", ["tag", "jitter_ms", "datagramas_perdidos", "datagramas_total", "perda_pct"], perdas)
    cabecalho = ["tag", "intervalo_s", "duracao_s", "quadros", "bytes_quadros", "bytes_por_s",
                 "ciclos_polling", "bytes_stats_por_ciclo", "bytes_stats_por_s"]
    for nome in CATEGORIAS_CONTROLE:
        cabecalho.extend(["msgs_" + nome, "bytes_" + nome])
    escreve("resumo_controle.csv", cabecalho, controle)
    agregado = agrega(fases)
    escreve("resumo_agregado.csv", ["grupo", "fase", "serie", "media", "desvio_padrao", "repeticoes"], agregado)

    for g, fase, serie, m, d, n in agregado:
        print("%-16s %-18s %-20s %9.3f +- %7.3f (n=%d)" % (g, fase, serie, m, d, n))
    for linha in perdas:
        print("udp", linha)
    for linha in controle:
        print("controle", linha[:9])


if __name__ == "__main__":
    if len(sys.argv) > 1:
        dados.RESULTS = sys.argv[1]
    main()
