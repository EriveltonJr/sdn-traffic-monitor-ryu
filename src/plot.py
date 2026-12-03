import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

import dados

FIGS = os.environ.get("FIGS_DIR", "figs")
CAPACIDADE_MBPS = float(os.environ.get("BANDA", "20"))
MARGEM_X = 8
FOLGA_Y = 1.16

AZUL = "#1f77b4"
VERMELHO = "#d62728"
VERDE = "#2ca02c"
PRETO = "#000000"
CINZA = "#7f7f7f"

ESTILOS = [(AZUL, "-"), (VERMELHO, "--"), (VERDE, "-.")]
NOMES_FASE = {"TCP": "só TCP", "UDP": "só UDP", "TCP e UDP": "TCP + UDP"}
EIXO_X = "Tempo relativo ao início do fluxo TCP (s)"


def estilo():
    plt.rcParams.update({
        "font.size": 9,
        "font.weight": "bold",
        "axes.labelweight": "bold",
        "axes.titleweight": "bold",
        "axes.titlesize": 9.5,
        "axes.linewidth": 1.0,
        "axes.edgecolor": PRETO,
        "xtick.direction": "out",
        "ytick.direction": "out",
        "legend.frameon": False,
        "legend.fontsize": 8,
        "lines.linewidth": 1.6,
    })


def descricao(tag):
    if dados.grupo(tag) == tag:
        return "%s, polling de %g s" % (tag.split("_")[0], dados.intervalo_polling(tag))
    return "%s, execução %s" % (dados.grupo(tag), tag.rsplit("_", 1)[1])


def limites_x(tag, ref):
    jan = dados.janelas(tag)
    if not jan:
        return None
    inicio = min(a for a, b in jan.values()) - ref
    fim = max(b for a, b in jan.values()) - ref
    return inicio - MARGEM_X, fim + MARGEM_X


def recorta(pontos, limites):
    if not limites:
        return pontos
    return [p for p in pontos if limites[0] <= p[0] <= limites[1]]


def fases(ax, tag):
    ref = dados.referencia(tag)
    for nome, inicio, fim in dados.fases(tag):
        a, b = inicio - ref, fim - ref
        rotulo = NOMES_FASE.get(nome.split(" (")[0], nome)
        ax.text((a + b) / 2, 0.975, rotulo, transform=ax.get_xaxis_transform(), ha="center", va="top",
                fontsize=7.5, color=CINZA)
    for a, b in dados.janelas(tag).values():
        for x in (a - ref, b - ref):
            ax.axvline(x, color=CINZA, lw=0.8, ls=(0, (3, 3)), zorder=0)


def linha_capacidade(ax):
    ax.axhline(CAPACIDADE_MBPS, color=PRETO, lw=0.9, ls=":", zorder=1,
               label="capacidade do enlace (%g Mbit/s)" % CAPACIDADE_MBPS)


def degraus(ax, pontos, cor, traco, rotulo, largura=1.6, zorder=3, alfa=1.0):
    ax.step([p[0] for p in pontos], [p[1] for p in pontos], where="pre", color=cor, ls=traco, lw=largura,
            alpha=alfa, zorder=zorder, label=rotulo)


def acabamento(ax, rotulo_y, ncol=2):
    ax.set_xlabel(EIXO_X)
    ax.set_ylabel(rotulo_y)
    alcas, rotulos = ax.get_legend_handles_labels()
    ordem = sorted(range(len(rotulos)), key=lambda i: rotulos[i].startswith("capacidade"))
    ax.legend([alcas[i] for i in ordem], [rotulos[i] for i in ordem], loc="upper center",
              bbox_to_anchor=(0.5, -0.2), ncol=ncol)


def salvar(fig, nome):
    os.makedirs(FIGS, exist_ok=True)
    destino = os.path.join(FIGS, nome)
    fig.savefig(destino, dpi=300, bbox_inches="tight")
    plt.close(fig)
    print("gerado", destino)


def grafico_portas(tag):
    ref = dados.referencia(tag)
    lim = limites_x(tag, ref)
    fig, ax = plt.subplots(figsize=(6.5, 3.2))
    fases(ax, tag)
    linha_capacidade(ax)
    degraus(ax, recorta(dados.pontos_porta(tag, "2", "tx_kbps", ref), lim), VERDE, "-",
            "Porta 2, tx (switch para h2)", largura=3.4, zorder=2, alfa=0.4)
    degraus(ax, recorta(dados.pontos_porta(tag, "1", "rx_kbps", ref), lim), AZUL, "-",
            "Porta 1, rx (h1 para o switch)")
    degraus(ax, recorta(dados.pontos_porta(tag, "3", "rx_kbps", ref), lim), VERMELHO, "--",
            "Porta 3, rx (h3 para o switch)")
    ax.set_xlim(*lim)
    ax.set_ylim(0, CAPACIDADE_MBPS * FOLGA_Y)
    ax.set_title("Vazão por porta medida pelo Ryu (%s)" % descricao(tag))
    acabamento(ax, "Vazão (Mbit/s)")
    salvar(fig, tag + "_vazao_portas.png")


def grafico_pacotes(tag):
    ref = dados.referencia(tag)
    lim = limites_x(tag, ref)
    series = []
    for nome, (cor, traco) in zip(("TCP", "UDP"), ESTILOS):
        pontos = recorta(dados.pontos_fluxo(tag, nome, ref, "packet_count"), lim)
        if pontos:
            series.append((nome, cor, traco, pontos))
    if not series:
        print("sem fluxos iperf em", tag)
        return
    fig, ax = plt.subplots(figsize=(6.5, 3.2))
    fases(ax, tag)
    maximo = 0
    for nome, cor, traco, pontos in series:
        origem = dados.ORIGENS[nome][0]
        ax.plot([p[0] for p in pontos], [p[1] / 1000 for p in pontos], color=cor, ls=traco,
                label="%s %s para %s:%s" % (nome, origem, dados.IP_DESTINO, dados.PORTA_IPERF))
        maximo = max(maximo, max(p[1] / 1000 for p in pontos))
    ax.set_xlim(*lim)
    ax.set_ylim(0, maximo * FOLGA_Y)
    ax.set_title("Pacotes acumulados por fluxo (%s)" % descricao(tag))
    acabamento(ax, "packet_count (milhares)")
    salvar(fig, tag + "_pacotes_fluxos.png")


def grafico_iperf_vs_ryu(tag):
    ref = dados.referencia(tag)
    lim = limites_x(tag, ref)
    paineis = [("TCP", "Fluxo TCP (h1 para h2)", "iperf_tcp.csv", AZUL),
               ("UDP", "Fluxo UDP (h3 para h2), no receptor", "iperf_srv_udp.csv", VERMELHO)]
    fig, eixos = plt.subplots(1, 2, figsize=(7.2, 3.0))
    for ax, (nome, titulo, sufixo, cor) in zip(eixos, paineis):
        fases(ax, tag)
        ryu = recorta(dados.pontos_fluxo(tag, nome, ref), lim)
        iperf = [(t, v) for t, v, d in recorta(dados.pontos_iperf(tag, sufixo, ref), lim)]
        maximo = max([v for _, v in ryu + iperf] or [1])
        if ryu:
            degraus(ax, ryu, cor, "-", "Ryu %s (quadro Ethernet)" % nome)
        if iperf:
            degraus(ax, iperf, PRETO, ":", "iperf (carga útil)", largura=1.3)
        ax.set_xlim(*lim)
        ax.set_ylim(0, maximo * FOLGA_Y)
        ax.set_title(titulo)
        ax.set_xlabel("Tempo (s)")
        ax.set_ylabel("Vazão (Mbit/s)")
    alcas, rotulos = [], []
    for ax in eixos:
        for alca, rotulo in zip(*ax.get_legend_handles_labels()):
            if rotulo not in rotulos:
                alcas.append(alca)
                rotulos.append(rotulo)
    fig.legend(alcas, rotulos, loc="upper center", bbox_to_anchor=(0.5, 0.02), ncol=3)
    fig.suptitle("Vazão por fluxo: Ryu e iperf (%s)" % descricao(tag), fontweight="bold", fontsize=10)
    fig.tight_layout()
    salvar(fig, tag + "_iperf_vs_ryu.png")


def grafico_repeticoes(prefixo, porta, coluna):
    tags = [t for t in dados.tags_disponiveis() if dados.grupo(t) == prefixo and t != prefixo]
    if len(tags) < 2:
        return
    fig, ax = plt.subplots(figsize=(6.5, 3.2))
    fases(ax, tags[0])
    linha_capacidade(ax)
    for tag, (cor, traco) in zip(tags, ESTILOS):
        ref = dados.referencia(tag)
        pontos = recorta(dados.pontos_porta(tag, porta, coluna, ref), limites_x(tag, ref))
        degraus(ax, pontos, cor, traco, "execução " + tag.rsplit("_", 1)[1], largura=1.4)
    ax.set_xlim(*limites_x(tags[0], dados.referencia(tags[0])))
    ax.set_ylim(0, CAPACIDADE_MBPS * FOLGA_Y)
    sentido = coluna.split("_")[0]
    ax.set_title("Vazão na porta %s (%s) nas três execuções do cenário %s" % (porta, sentido, prefixo))
    acabamento(ax, "Vazão (Mbit/s)")
    salvar(fig, "%s_repeticoes_porta%s_%s.png" % (prefixo, porta, sentido))


def grafico_intervalos(tag_curto, tag_longo, porta="2", coluna="tx_kbps"):
    if not (dados.existe(tag_curto, "ports.csv") and dados.existe(tag_longo, "ports.csv")):
        return
    fig, ax = plt.subplots(figsize=(6.5, 3.2))
    fases(ax, tag_curto)
    linha_capacidade(ax)
    for tag, (cor, traco) in zip((tag_curto, tag_longo), ESTILOS):
        ref = dados.referencia(tag)
        pontos = recorta(dados.pontos_porta(tag, porta, coluna, ref), limites_x(tag, ref))
        degraus(ax, pontos, cor, traco, "polling de %g s (%s)" % (dados.intervalo_polling(tag), tag))
    ax.set_xlim(*limites_x(tag_curto, dados.referencia(tag_curto)))
    ax.set_ylim(0, CAPACIDADE_MBPS * FOLGA_Y)
    ax.set_title("Efeito do intervalo de polling na vazão da porta %s (%s)" % (porta, coluna.split("_")[0]))
    acabamento(ax, "Vazão (Mbit/s)")
    salvar(fig, "comparacao_intervalo_polling.png")


def graficos_da_tag(tag):
    grafico_portas(tag)
    grafico_pacotes(tag)
    grafico_iperf_vs_ryu(tag)


def main(argumentos):
    estilo()
    if not argumentos:
        sys.exit("uso: python src/plot.py <tag> [<tag> ...] | --todos")
    if argumentos[0] != "--todos":
        for tag in argumentos:
            graficos_da_tag(tag)
        return
    for tag in dados.tags_disponiveis():
        graficos_da_tag(tag)
    grafico_repeticoes("baseline", "2", "tx_kbps")
    grafico_repeticoes("anomalia", "2", "tx_kbps")
    grafico_repeticoes("anomalia", "1", "rx_kbps")
    grafico_intervalos("baseline_1", "baseline_int10")


if __name__ == "__main__":
    main(sys.argv[1:])
