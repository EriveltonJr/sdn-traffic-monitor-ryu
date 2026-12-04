import csv
import json
import os
import time

from ryu.app import simple_switch_13
from ryu.app.wsgi import ControllerBase, WSGIApplication, route
from ryu.controller import ofp_event
from ryu.controller.handler import DEAD_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.lib import hub
from ryu.lib.packet import ethernet, ether_types, in_proto, ipv4, packet, tcp, udp
from ryu.ofproto import ofproto_v1_3
from webob import Response

# Configuração por variáveis de ambiente, para que cada execução do
# experimento grave seus CSVs com uma tag própria sem alterar o código.
INTERVALO = float(os.environ.get("MONITOR_INTERVALO", "10"))
TAG = os.environ.get("MONITOR_TAG", "run")
CSV_DIR = os.environ.get("MONITOR_CSV_DIR", "results")

CAMPOS_PORTAS = ["timestamp", "dpid", "porta", "rx_packets", "tx_packets",
                 "rx_bytes", "tx_bytes", "rx_errors", "tx_errors",
                 "rx_kbps", "tx_kbps"]
CAMPOS_FLUXOS = ["timestamp", "dpid", "in_port", "out_port", "eth_src",
                 "eth_dst", "ipv4_src", "ipv4_dst", "proto", "src_port",
                 "dst_port", "packet_count", "byte_count", "kbps"]


def vazao_kbps(bytes_atual, bytes_anterior, t_atual, t_anterior):
    # Vazão média entre duas coletas. Um contador menor que o anterior indica
    # que a regra foi reinstalada no switch; nesse caso a amostra é descartada.
    dt = t_atual - t_anterior
    delta = bytes_atual - bytes_anterior
    if dt <= 0 or delta < 0:
        return 0.0
    return delta * 8.0 / dt / 1000.0


# API REST com a última coleta de portas e fluxos, servida pelo WSGI do Ryu
# na porta 8080.
class MonitorRest(ControllerBase):

    def __init__(self, req, link, data, **config):
        super(MonitorRest, self).__init__(req, link, data, **config)
        self.monitor = data["monitor"]

    @staticmethod
    def _json(objeto):
        return Response(content_type="application/json",
                        body=json.dumps(objeto).encode("utf-8"))

    @route("monitor_ports", "/monitor/ports", methods=["GET"])
    def portas(self, req, **kwargs):
        itens = [p for lista in self.monitor.ultimas_portas.values() for p in lista]
        return self._json(itens)

    @route("monitor_flows", "/monitor/flows", methods=["GET"])
    def fluxos(self, req, **kwargs):
        itens = [f for lista in self.monitor.ultimos_fluxos.values() for f in lista]
        return self._json(itens)

    @route("monitor_config", "/monitor/config", methods=["GET"])
    def configuracao(self, req, **kwargs):
        return self._json({"intervalo": INTERVALO, "tag": TAG,
                           "switches": sorted(self.monitor.datapaths.keys())})


# Estende o switch de aprendizagem L2 do Ryu (SimpleSwitch13). O encaminhamento
# continua o mesmo; a classe acrescenta a coleta periódica de estatísticas.
class SimpleMonitor13(simple_switch_13.SimpleSwitch13):

    _CONTEXTS = {"wsgi": WSGIApplication}

    def __init__(self, *args, **kwargs):
        super(SimpleMonitor13, self).__init__(*args, **kwargs)
        self.datapaths = {}
        # Última leitura de cada porta e de cada fluxo, usada no cálculo da vazão.
        self.prev_port = {}
        self.prev_flow = {}
        self.ultimas_portas = {}
        self.ultimos_fluxos = {}

        os.makedirs(CSV_DIR, exist_ok=True)
        self.f_portas = open(os.path.join(CSV_DIR, TAG + "_ports.csv"), "w", newline="")
        self.f_fluxos = open(os.path.join(CSV_DIR, TAG + "_flows.csv"), "w", newline="")
        self.w_portas = csv.writer(self.f_portas)
        self.w_fluxos = csv.writer(self.f_fluxos)
        self.w_portas.writerow(CAMPOS_PORTAS)
        self.w_fluxos.writerow(CAMPOS_FLUXOS)

        kwargs["wsgi"].register(MonitorRest, {"monitor": self})

        self.logger.info("Monitor iniciado: intervalo=%ss tag=%s saida=%s",
                         INTERVALO, TAG, CSV_DIR)
        # Corrotina do eventlet que dispara as requisições de estatísticas.
        self.monitor_thread = hub.spawn(self._monitor)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match["in_port"]

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]
        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][eth.src] = in_port

        if eth.dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][eth.dst]
        else:
            out_port = ofproto.OFPP_FLOOD
        actions = [parser.OFPActionOutput(out_port)]

        # Só instala regra quando o destino já é conhecido; em caso de flood o
        # pacote volta ao controlador até o MAC de destino ser aprendido.
        if out_port != ofproto.OFPP_FLOOD:
            match = self._monta_match(parser, in_port, eth, pkt)
            if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                self.add_flow(datapath, 1, match, actions, msg.buffer_id)
                return
            self.add_flow(datapath, 1, match, actions)

        data = msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None
        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                  in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)

    # O SimpleSwitch13 original casa só in_port e MACs, o que juntaria TCP e UDP
    # do mesmo par de hosts em uma única regra. Para pacotes IPv4 o match inclui
    # endereços, protocolo e portas de transporte, e cada fluxo ganha contadores
    # próprios. Para os demais (ARP, por exemplo) o eth_type evita que uma regra
    # só de camada 2 passe a capturar o tráfego IP já monitorado.
    @staticmethod
    def _monta_match(parser, in_port, eth, pkt):
        ip = pkt.get_protocol(ipv4.ipv4)
        if ip is None:
            return parser.OFPMatch(in_port=in_port, eth_dst=eth.dst, eth_src=eth.src,
                                   eth_type=eth.ethertype)
        campos = dict(in_port=in_port, eth_src=eth.src, eth_dst=eth.dst,
                      eth_type=ether_types.ETH_TYPE_IP,
                      ipv4_src=ip.src, ipv4_dst=ip.dst, ip_proto=ip.proto)
        if ip.proto == in_proto.IPPROTO_TCP:
            t = pkt.get_protocol(tcp.tcp)
            if t is not None:
                campos.update(tcp_src=t.src_port, tcp_dst=t.dst_port)
        elif ip.proto == in_proto.IPPROTO_UDP:
            u = pkt.get_protocol(udp.udp)
            if u is not None:
                campos.update(udp_src=u.src_port, udp_dst=u.dst_port)
        return parser.OFPMatch(**campos)

    # Mantém a lista de switches conectados, que é a lista consultada no polling.
    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change_handler(self, ev):
        datapath = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            if datapath.id not in self.datapaths:
                self.logger.info("Switch conectado: dpid=%s", datapath.id)
                self.datapaths[datapath.id] = datapath
        elif ev.state == DEAD_DISPATCHER:
            if datapath.id in self.datapaths:
                self.logger.info("Switch desconectado: dpid=%s", datapath.id)
                del self.datapaths[datapath.id]

    # Laço de polling: a cada INTERVALO segundos pede as estatísticas de todos
    # os switches. As respostas chegam de forma assíncrona nos handlers abaixo.
    def _monitor(self):
        while True:
            for dp in list(self.datapaths.values()):
                self._request_stats(dp)
            hub.sleep(INTERVALO)

    def _request_stats(self, datapath):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        # OFPMP_FLOW: contadores de todas as regras da tabela.
        datapath.send_msg(parser.OFPFlowStatsRequest(datapath))
        # OFPMP_PORT_STATS: contadores de todas as portas (OFPP_ANY).
        datapath.send_msg(parser.OFPPortStatsRequest(datapath, 0, ofproto.OFPP_ANY))

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev):
        agora = time.time()
        dpid = ev.msg.datapath.id
        self.logger.info("--- FLUXOS dpid=%s ---", dpid)
        atuais = []
        for st in ev.msg.body:
            # Ignora a regra table-miss (prioridade 0) e considera só as regras
            # instaladas pelo switch de aprendizagem.
            if st.priority != 1:
                continue
            m = st.match
            proto = m.get("ip_proto", "-")
            if proto == in_proto.IPPROTO_TCP:
                sp, dp_ = m.get("tcp_src", "-"), m.get("tcp_dst", "-")
            elif proto == in_proto.IPPROTO_UDP:
                sp, dp_ = m.get("udp_src", "-"), m.get("udp_dst", "-")
            else:
                sp, dp_ = "-", "-"
            out_port = "-"
            try:
                out_port = st.instructions[0].actions[0].port
            except (IndexError, AttributeError):
                pass
            # A chave reproduz o match da regra para casar a leitura atual com a
            # anterior do mesmo fluxo.
            chave = (dpid, m.get("in_port"), m.get("eth_src"), m.get("eth_dst"),
                     m.get("ipv4_src"), m.get("ipv4_dst"), proto, sp, dp_)
            ant = self.prev_flow.get(chave)
            kbps = vazao_kbps(st.byte_count, ant[0], agora, ant[1]) if ant else 0.0
            self.prev_flow[chave] = (st.byte_count, agora)

            linha = [round(agora, 3), dpid, m.get("in_port"), out_port,
                     m.get("eth_src", "-"), m.get("eth_dst", "-"),
                     m.get("ipv4_src", "-"), m.get("ipv4_dst", "-"),
                     proto, sp, dp_, st.packet_count, st.byte_count, round(kbps, 2)]
            self.w_fluxos.writerow(linha)
            atuais.append(dict(zip(CAMPOS_FLUXOS, linha)))
            self.logger.info("in=%s out=%s %s:%s -> %s:%s proto=%s pkts=%d bytes=%d %.1f kbit/s",
                             linha[2], linha[3], linha[6], sp, linha[7], dp_,
                             proto, st.packet_count, st.byte_count, kbps)
        self.ultimos_fluxos[dpid] = atuais
        self.f_fluxos.flush()

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def _port_stats_reply_handler(self, ev):
        agora = time.time()
        dpid = ev.msg.datapath.id
        self.logger.info("--- PORTAS dpid=%s ---", dpid)
        atuais = []
        for st in sorted(ev.msg.body, key=lambda s: s.port_no):
            # Descarta portas reservadas, como a OFPP_LOCAL.
            if st.port_no >= ofproto_v1_3.OFPP_MAX:
                continue
            chave = (dpid, st.port_no)
            ant = self.prev_port.get(chave)
            if ant:
                rx_k = vazao_kbps(st.rx_bytes, ant[0], agora, ant[2])
                tx_k = vazao_kbps(st.tx_bytes, ant[1], agora, ant[2])
            else:
                rx_k = tx_k = 0.0
            self.prev_port[chave] = (st.rx_bytes, st.tx_bytes, agora)

            linha = [round(agora, 3), dpid, st.port_no,
                     st.rx_packets, st.tx_packets, st.rx_bytes, st.tx_bytes,
                     st.rx_errors, st.tx_errors, round(rx_k, 2), round(tx_k, 2)]
            self.w_portas.writerow(linha)
            atuais.append(dict(zip(CAMPOS_PORTAS, linha)))
            self.logger.info("porta=%s rx_pkts=%d tx_pkts=%d rx_bytes=%d tx_bytes=%d "
                             "rx_err=%d tx_err=%d rx=%.1f kbit/s tx=%.1f kbit/s",
                             st.port_no, st.rx_packets, st.tx_packets, st.rx_bytes,
                             st.tx_bytes, st.rx_errors, st.tx_errors, rx_k, tx_k)
        self.ultimas_portas[dpid] = atuais
        self.f_portas.flush()
