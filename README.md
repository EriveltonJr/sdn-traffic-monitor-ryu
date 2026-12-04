# Telemetria programável com Ryu: Traffic Monitor em OpenFlow 1.3

Projeto final da disciplina Tópicos Avançados em Redes de Computadores, do Programa de Pós-Graduação em Ciência da Computação da Universidade Federal do Piauí (PPGCC/UFPI), ministrada pelo Prof. Dr. Rayner Gomes Sousa.

Autor: Francisco Erivelton.

- Artigo: [artigo/Telemetria_SDN_Ryu_Francisco_Erivelton.pdf](artigo/Telemetria_SDN_Ryu_Francisco_Erivelton.pdf)
- Vídeo de apresentação: [https://youtu.be/ChT_Rw0w0mw](https://youtu.be/ChT_Rw0w0mw)

## Descrição

A aplicação `src/monitor_traffic.py` estende o switch de aprendizagem L2 do Ryu (`SimpleSwitch13`) com um monitor de tráfego baseado no `SimpleMonitor13` do capítulo Traffic Monitor do livro do Ryu. O monitor:

- consulta periodicamente os switches por meio de uma corrotina iniciada com `hub.spawn`, em intervalo configurável;
- envia `OFPFlowStatsRequest` e `OFPPortStatsRequest` e decodifica as respostas `OFPFlowStatsReply` e `OFPPortStatsReply`;
- registra, por fluxo, Datapath ID, portas de entrada e saída, endereços MAC e IPv4, protocolo, portas de transporte, `packet_count` e `byte_count`;
- registra, por porta, `rx_packets`, `tx_packets`, `rx_bytes`, `tx_bytes`, `rx_errors` e `tx_errors`;
- calcula a vazão instantânea em kbit/s pela variação de bytes entre duas coletas dividida pelo tempo decorrido;
- exporta os dados em CSV e os expõe em uma API REST/JSON.

Para que as estatísticas distingam os fluxos ICMP, TCP e UDP, as regras instaladas pelo switch casam também endereço IPv4, protocolo e portas de transporte quando o pacote é IPv4. Para os demais pacotes (por exemplo ARP), a regra casa porta de entrada, endereços MAC e `eth_type`. Sem o `eth_type`, uma renovação de ARP instalaria uma regra apenas de camada 2, de mesma prioridade, que passaria a capturar o tráfego IP já monitorado e zeraria os contadores dos fluxos.

A vazão é calculada por

```
vazão (kbit/s) = (bytes_atual - bytes_anterior) × 8 / (t_atual - t_anterior) / 1000
```

e vale zero quando o intervalo é nulo ou quando o contador diminui, por exemplo após a reinstalação de uma regra.

## Estrutura do repositório

```
sdn-traffic-monitor-ryu/
  README.md
  requirements.txt
  src/monitor_traffic.py      aplicação Ryu (switch L2, monitor e API REST)
  src/dados.py                leitura dos CSVs do monitor, do iperf e do ping
  src/plot.py                 geração dos gráficos
  src/resumo.py               médias por fase, máximos, perdas e canal de controle
  tests/test_monitor.py       teste unitário do monitor
  cenarios/*.mn               comandos dos cenários para o CLI do Mininet (source)
  results/                    CSVs gerados nos experimentos
  figs/                       gráficos gerados
  docs/artigo-base/           ficha do artigo analisado na Trilha B
  docs/arquitetura/           diagramas da arquitetura proposta
  artigo/                     artigo final em PDF
```

## Pré-requisitos

Ambiente em que o projeto foi testado:

| Componente | Versão |
|---|---|
| Docker Desktop (Windows 11, WSL2) | kernel 6.6.87.1-microsoft-standard-WSL2 |
| Ubuntu (containers `ryu` e `mn`) | 20.04 |
| Python do controlador | 3.8.10 |
| Ryu | 4.34 |
| eventlet | 0.30.2 |
| WebOb | 1.8.11 |
| tshark (opcional, canal de controle) | versão do Ubuntu 20.04 |
| Mininet | 2.2.2 |
| Open vSwitch | 2.13.8 |
| iperf | 2.0.13 |
| Python e matplotlib no host (gráficos) | 3.13 e 3.10 |

São usados dois containers Ubuntu 20.04: `ryu`, com o Ryu instalado (`pip install -r requirements.txt`), e `mn`, com Mininet, Open vSwitch e iperf, executado com `--privileged`. Os comandos abaixo usam `docker`; no WSL, use `docker.exe` se o cliente Linux não estiver instalado. Todos os comandos executados no host partem da raiz do repositório.

## Configuração do monitor

| Variável | Padrão | Função |
|---|---|---|
| `MONITOR_INTERVALO` | `10` | intervalo de polling, em segundos |
| `MONITOR_TAG` | `run` | prefixo dos arquivos CSV gerados |
| `MONITOR_CSV_DIR` | `results` | diretório de saída dos CSVs |

Cada execução gera `<TAG>_ports.csv` e `<TAG>_flows.csv`.

## Passo a passo dos experimentos

### 1. Preparação (uma vez)

```
docker start ryu mn
docker exec ryu mkdir -p /root/sdn-traffic-monitor-ryu /root/resultados
docker cp src ryu:/root/sdn-traffic-monitor-ryu/
docker cp tests ryu:/root/sdn-traffic-monitor-ryu/
docker exec mn mkdir -p /root/resultados
docker cp cenarios mn:/root/
docker exec -w /root/sdn-traffic-monitor-ryu ryu python tests/test_monitor.py
docker inspect -f "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}" ryu
```

O teste deve imprimir `TODOS OS TESTES PASSARAM`. O último comando mostra o IP do container `ryu` (aqui, `172.17.0.2`), usado pelo Mininet para alcançar o controlador.

### 2. Terminal 1: controlador

```
docker exec -it ryu bash
cd /root/sdn-traffic-monitor-ryu
TAG=baseline_1
INTERVALO=2
tshark -i eth0 -f "tcp port 6653" -F pcap -w /root/resultados/${TAG}_ctrl.pcap -q &
MONITOR_TAG=$TAG MONITOR_INTERVALO=$INTERVALO MONITOR_CSV_DIR=/root/resultados ryu-manager src/monitor_traffic.py
```

As variáveis `TAG` e `INTERVALO` mudam a cada execução (seção 8). A captura com `tshark` é opcional e serve para medir o tráfego do canal de controle. O Ryu imprime, a cada intervalo, as tabelas de fluxos e de portas com a vazão em kbit/s.

### 3. Terminal 2: Mininet

```
docker exec -it mn bash
service openvswitch-switch start
pgrep ovs-vswitchd || ovs-vswitchd --pidfile --detach --log-file
mn -c
mn --topo single,3 --controller remote,ip=172.17.0.2,port=6653 --switch ovsk,protocols=OpenFlow13 --link tc,bw=20
```

No kernel WSL2 do Docker Desktop, o `service openvswitch-switch start` inicia apenas o `ovsdb-server`, porque o `modprobe openvswitch` falha mesmo com o módulo já embutido no kernel. Sem o `ovs-vswitchd`, o Mininet fica parado na criação do switch. A segunda linha inicia o processo quando ele não está em execução.

O comando do enunciado não limita a banda. Este trabalho acrescenta `--link tc,bw=20`, que limita cada enlace a 20 Mbit/s com HTB. A escolha torna a saturação observável e reproduzível: sem o limite, a vazão entre interfaces virtuais depende apenas da CPU do host, e o UDP de 10 Mbit/s do enunciado não chegaria a disputar o enlace com o TCP.

Dentro do CLI do Mininet, desligue os offloads de segmentação das interfaces virtuais. Com eles ligados, o kernel entrega ao switch segmentos TCP de dezenas de kilobytes, e o `packet_count` deixa de corresponder a quadros Ethernet de até 1.500 bytes.

```
mininet> source /root/cenarios/offload.mn
```

A última linha do arquivo mostra o estado dos offloads em h1, e as três opções devem aparecer como `off`.

Os comandos dos cenários são lidos de arquivos com `source`, em vez de colados no CLI. Enquanto um comando em primeiro plano (como `sh sleep`) está em execução, o Mininet repassa o que é digitado ao processo do host, e uma colagem de várias linhas chega corrompida aos comandos seguintes.

### 4. Cenário baseline

Tráfego leve ICMP de h1 para h2, TCP de h1 para h2 por 30 s e, 10 s depois, UDP a 10 Mbit/s de h3 para h2 por 30 s. As saídas ficam em `/root/resultados` no container `mn`, com o prefixo provisório `atual_`, de modo que o arquivo é o mesmo em todas as execuções. O cenário dura cerca de 50 s e termina listando o diretório de resultados.

```
mininet> source /root/cenarios/baseline.mn
```

Conteúdo de [cenarios/baseline.mn](cenarios/baseline.mn):

```
h2 iperf -s -i 2 -y C > /root/resultados/atual_iperf_srv_tcp.csv &
h2 iperf -s -u -i 2 -y C > /root/resultados/atual_iperf_srv_udp.csv &
h1 ping -D -i 1 -c 50 10.0.0.2 > /root/resultados/atual_ping.txt &
sh sleep 5
h1 iperf -c 10.0.0.2 -t 30 -i 2 -y C > /root/resultados/atual_iperf_tcp.csv &
sh sleep 10
h3 iperf -c 10.0.0.2 -u -b 10M -t 30 -i 2 -y C > /root/resultados/atual_iperf_udp.csv &
sh sleep 35
h2 pkill iperf
sh ls -l /root/resultados
```

### 5. Cenário anomalia

TCP de h1 para h2 por 40 s com uma rajada UDP de 50 Mbit/s de h3 para h2, por 10 s, iniciada 12 s após o TCP.

```
mininet> source /root/cenarios/anomalia.mn
```

Conteúdo de [cenarios/anomalia.mn](cenarios/anomalia.mn):

```
h2 iperf -s -i 2 -y C > /root/resultados/atual_iperf_srv_tcp.csv &
h2 iperf -s -u -i 2 -y C > /root/resultados/atual_iperf_srv_udp.csv &
h1 ping -D -i 1 -c 55 10.0.0.2 > /root/resultados/atual_ping.txt &
sh sleep 5
h1 iperf -c 10.0.0.2 -t 40 -i 2 -y C > /root/resultados/atual_iperf_tcp.csv &
sh sleep 12
h3 iperf -c 10.0.0.2 -u -b 50M -t 10 -i 2 -y C > /root/resultados/atual_iperf_udp.csv &
sh sleep 35
h2 pkill iperf
sh ls -l /root/resultados
```

### 6. Terminal 3: API REST

Durante o cenário, a API pode ser consultada a partir do host:

```
docker exec ryu curl -s localhost:8080/monitor/config
docker exec ryu curl -s localhost:8080/monitor/ports
docker exec ryu curl -s localhost:8080/monitor/flows
```

| Rota | Conteúdo |
|---|---|
| `GET /monitor/config` | intervalo, tag e switches conectados |
| `GET /monitor/ports` | contadores e vazão por porta na última coleta |
| `GET /monitor/flows` | contadores e vazão por fluxo na última coleta |

### 7. Encerramento de cada execução

1. No CLI do Mininet: `exit`.
2. No terminal do Mininet, renomeie as saídas com a tag da execução e limpe a topologia:

   ```
   TAG=baseline_1
   for f in /root/resultados/atual_*; do mv "$f" "${f/atual_/${TAG}_}"; done
   mn -c
   ```

3. No terminal do Ryu: `Ctrl+C` e, em seguida, `pkill -INT tshark`.

Cada execução precisa de uma nova instância do Ryu, com outra `MONITOR_TAG`, e de uma nova topologia, para que os contadores comecem do zero. Para a próxima execução, repita as seções 2 e 3, inclusive o desligamento dos offloads.

### 8. Execuções realizadas

| Tag | Cenário | `MONITOR_INTERVALO` |
|---|---|---|
| `baseline_1`, `baseline_2`, `baseline_3` | baseline | 2 |
| `anomalia_1`, `anomalia_2`, `anomalia_3` | anomalia | 2 |
| `baseline_int10` | baseline | 10 |

Em cada execução, a tag é informada em dois lugares: na variável `TAG` do terminal do Ryu (seção 2) e na renomeação do terminal do Mininet (seção 7).

### 9. Cópia dos resultados e gráficos

No host, a partir da raiz do repositório:

```
docker cp ryu:/root/resultados/. results/
docker cp mn:/root/resultados/. results/
python src/plot.py --todos
python src/resumo.py
```

O `plot.py` gera em `figs/`, para cada tag, a vazão por porta (`_vazao_portas.png`), o `packet_count` acumulado dos fluxos iperf (`_pacotes_fluxos.png`) e a comparação entre a vazão medida pelo Ryu e a reportada pelo iperf (`_iperf_vs_ryu.png`). Também gera a sobreposição das repetições e a comparação entre os intervalos de 2 s e 10 s. Para uma única execução: `python src/plot.py baseline_1`.

O `resumo.py` grava em `results/`:

| Arquivo | Conteúdo |
|---|---|
| `resumo_fases.csv` | média de cada série em cada fase (só TCP, TCP e UDP, só UDP) |
| `resumo_agregado.csv` | média e desvio padrão entre as repetições |
| `resumo_maximos.csv` | máximo de cada série em cada execução |
| `resumo_udp.csv` | jitter e perda de datagramas reportados pelo servidor UDP |
| `resumo_controle.csv` | bytes e mensagens OpenFlow por categoria no canal de controle, ciclos de polling, bytes de estatísticas por ciclo e por segundo |

As fases são delimitadas pelas janelas dos clientes iperf, reconstruídas a partir do carimbo de tempo das linhas `-y C`. Esse carimbo tem resolução de 1 s e usa o fuso do container (UTC); se o container usar outro fuso, informe a diferença em horas na variável `FUSO_IPERF_HORAS`.

## Artigo

O artigo do trabalho, no modelo da SBC, está em [artigo/Telemetria_SDN_Ryu_Francisco_Erivelton.pdf](artigo/Telemetria_SDN_Ryu_Francisco_Erivelton.pdf). Ele descreve a metodologia, os resultados da telemetria, a análise da Trilha B, a arquitetura proposta e a comparação com o monitoramento tradicional.

## Vídeo

A apresentação para a turma, com a demonstração no terminal, está em [https://youtu.be/ChT_Rw0w0mw](https://youtu.be/ChT_Rw0w0mw).

## Artigo analisado (Trilha B)

RAZA, M.; SAEED, M. J.; RIAZ, M. B.; SATTAR, M. A. Federated Learning for Privacy-Preserving Intrusion Detection in Software-Defined Networks. IEEE Access, v. 12, p. 69551-69567, 2024. DOI: [10.1109/ACCESS.2024.3395997](https://doi.org/10.1109/ACCESS.2024.3395997).

A ficha de leitura está em [docs/artigo-base/ficha-do-artigo.md](docs/artigo-base/ficha-do-artigo.md).
