import json
import os
import sys
import tempfile
import csv
from types import SimpleNamespace as NS

CSV_TMP = tempfile.mkdtemp()
os.environ["MONITOR_CSV_DIR"] = CSV_TMP
os.environ["MONITOR_TAG"] = "teste"
os.environ["MONITOR_INTERVALO"] = "2"

AQUI = os.path.dirname(os.path.abspath(__file__))
for caminho in (AQUI, os.path.join(AQUI, "..", "src")):
    sys.path.insert(0, caminho)

from ryu.lib.packet import arp, ether_types, ethernet, icmp, ipv4, packet, tcp, udp
from ryu.ofproto import ofproto_v1_3, ofproto_v1_3_parser

import monitor_traffic as mt

H1 = "00:00:00:00:00:01"
H2 = "00:00:00:00:00:02"


class DatapathFalso:
    id = 1
    ofproto = ofproto_v1_3
    ofproto_parser = ofproto_v1_3_parser

    def __init__(self):
        self.enviadas = []

    def send_msg(self, msg):
        self.enviadas.append(msg)


def criar_app():
    wsgi = NS(registros=[], register=lambda *a, **k: wsgi.registros.append((a, k)))
    app = mt.SimpleMonitor13(wsgi=wsgi)
    assert wsgi.registros and wsgi.registros[0][0][0] is mt.MonitorRest
    return app


def packet_in(dp, pkt, in_port):
    pkt.serialize()
    msg = NS(datapath=dp, match={"in_port": in_port}, data=bytes(pkt.data),
             buffer_id=ofproto_v1_3.OFP_NO_BUFFER,
             msg_len=len(pkt.data), total_len=len(pkt.data))
    return NS(msg=msg)


def pacote_ip(l4):
    p = packet.Packet()
    p.add_protocol(ethernet.ethernet(dst=H2, src=H1, ethertype=ether_types.ETH_TYPE_IP))
    proto = {tcp.tcp: 6, udp.udp: 17, icmp.icmp: 1}[type(l4)]
    p.add_protocol(ipv4.ipv4(src="10.0.0.1", dst="10.0.0.2", proto=proto))
    p.add_protocol(l4)
    return p


def pacote_arp(origem, destino, mac_origem, mac_destino):
    p = packet.Packet()
    p.add_protocol(ethernet.ethernet(dst=mac_destino, src=mac_origem,
                                     ethertype=ether_types.ETH_TYPE_ARP))
    p.add_protocol(arp.arp(opcode=1, src_mac=mac_origem, src_ip=origem,
                           dst_mac=mac_destino, dst_ip=destino))
    return p


def testa_vazao():
    assert abs(mt.vazao_kbps(2500000, 1250000, 12.0, 10.0) - 5000.0) < 1e-6
    assert mt.vazao_kbps(100, 200, 12, 10) == 0.0
    assert mt.vazao_kbps(200, 100, 10, 10) == 0.0


def testa_packet_in(app, dp):
    app._packet_in_handler(packet_in(dp, pacote_ip(tcp.tcp(src_port=5555, dst_port=5001)), 1))
    assert dp.enviadas[-1].actions[0].port == ofproto_v1_3.OFPP_FLOOD
    app._packet_in_handler(packet_in(dp, pacote_arp("10.0.0.2", "10.0.0.1", H2, H1), 2))
    assert app.mac_to_port[1][H2] == 2

    casos = [(tcp.tcp(src_port=5555, dst_port=5001), "tcp_dst", 5001),
             (udp.udp(src_port=4444, dst_port=5001), "udp_dst", 5001),
             (icmp.icmp(type_=8, code=0, csum=0, data=icmp.echo(1, 1, b"x")), "ip_proto", 1)]
    for l4, campo, valor in casos:
        antes = len(dp.enviadas)
        app._packet_in_handler(packet_in(dp, pacote_ip(l4), 1))
        novas = dp.enviadas[antes:]
        flowmod = [m for m in novas if isinstance(m, ofproto_v1_3_parser.OFPFlowMod)][0]
        saida = [m for m in novas if isinstance(m, ofproto_v1_3_parser.OFPPacketOut)]
        campos = dict(flowmod.match.items())
        assert campos["ipv4_src"] == "10.0.0.1" and campos[campo] == valor
        assert flowmod.instructions[0].actions[0].port == 2 and saida

    antes = len(dp.enviadas)
    app._packet_in_handler(packet_in(dp, pacote_arp("10.0.0.1", "10.0.0.2", H1, H2), 1))
    flowmod = [m for m in dp.enviadas[antes:] if isinstance(m, ofproto_v1_3_parser.OFPFlowMod)][0]
    campos = dict(flowmod.match.items())
    assert "ipv4_src" not in campos
    assert campos["eth_type"] == ether_types.ETH_TYPE_ARP


def testa_polling(app, dp):
    app._state_change_handler(NS(datapath=dp, state=mt.MAIN_DISPATCHER))
    antes = len(dp.enviadas)
    app._request_stats(dp)
    tipos = {type(m).__name__ for m in dp.enviadas[antes:]}
    assert tipos == {"OFPFlowStatsRequest", "OFPPortStatsRequest"}


def estatisticas_fluxo(bytes_, pacotes):
    match = ofproto_v1_3_parser.OFPMatch(
        in_port=1, eth_src=H1, eth_dst=H2, eth_type=0x0800, ipv4_src="10.0.0.1",
        ipv4_dst="10.0.0.2", ip_proto=17, udp_src=4444, udp_dst=5001)
    instrucao = NS(actions=[NS(port=2)])
    table_miss = NS(priority=0, match=ofproto_v1_3_parser.OFPMatch(),
                    byte_count=1, packet_count=1, instructions=[])
    fluxo = NS(priority=1, match=match, byte_count=bytes_, packet_count=pacotes,
               instructions=[instrucao])
    return [table_miss, fluxo]


def estatisticas_porta(rx, tx):
    porta = NS(port_no=1, rx_packets=10, tx_packets=5, rx_bytes=rx, tx_bytes=tx,
               rx_errors=0, tx_errors=0)
    local = NS(port_no=ofproto_v1_3.OFPP_LOCAL, rx_packets=0, tx_packets=0,
               rx_bytes=0, tx_bytes=0, rx_errors=0, tx_errors=0)
    return [porta, local]


def testa_estatisticas_e_rest(app, dp):
    relogio = [1000.0]
    original = mt.time.time
    mt.time.time = lambda: relogio[0]
    try:
        app._flow_stats_reply_handler(NS(msg=NS(datapath=dp, body=estatisticas_fluxo(1000000, 800))))
        app._port_stats_reply_handler(NS(msg=NS(datapath=dp, body=estatisticas_porta(1000000, 500000))))
        relogio[0] = 1002.0
        app._flow_stats_reply_handler(NS(msg=NS(datapath=dp, body=estatisticas_fluxo(2250000, 1800))))
        app._port_stats_reply_handler(NS(msg=NS(datapath=dp, body=estatisticas_porta(2250000, 500000))))
    finally:
        mt.time.time = original
    app.f_portas.flush()
    app.f_fluxos.flush()

    with open(os.path.join(CSV_TMP, "teste_ports.csv"), newline="") as f:
        portas = list(csv.DictReader(f))
    with open(os.path.join(CSV_TMP, "teste_flows.csv"), newline="") as f:
        fluxos = list(csv.DictReader(f))
    assert len(portas) == 2 and len(fluxos) == 2
    assert float(portas[1]["rx_kbps"]) == 5000.0 and float(portas[1]["tx_kbps"]) == 0.0
    assert float(fluxos[1]["kbps"]) == 5000.0 and fluxos[1]["dst_port"] == "5001"
    assert fluxos[1]["out_port"] == "2"

    rest = mt.MonitorRest(None, None, {"monitor": app})
    resposta = rest.portas(None)
    assert resposta.content_type == "application/json"
    itens = json.loads(resposta.body)
    assert len(itens) == 1 and itens[0]["rx_kbps"] == 5000.0 and itens[0]["porta"] == 1
    itens = json.loads(rest.fluxos(None).body)
    assert len(itens) == 1 and itens[0]["kbps"] == 5000.0 and itens[0]["proto"] == 17
    cfg = json.loads(rest.configuracao(None).body)
    assert cfg == {"intervalo": 2.0, "tag": "teste", "switches": [1]}


def main():
    testa_vazao()
    app = criar_app()
    dp = DatapathFalso()
    testa_packet_in(app, dp)
    testa_polling(app, dp)
    testa_estatisticas_e_rest(app, dp)
    print("TODOS OS TESTES PASSARAM")


if __name__ == "__main__":
    main()
