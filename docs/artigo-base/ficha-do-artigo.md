# Ficha de leitura do artigo-base

Nas citações de página uso a forma `p. X/Y`, em que X é a página do PDF e Y é a paginação da revista (Y = 69550 + X). Adotei as duas numerações porque o PDF começa na página 69551 da IEEE Access, e indicar apenas uma delas me fez perder tempo nas primeiras releituras.

## 1. Referência

RAZA, M.; SAEED, M. J.; RIAZ, M. B.; SATTAR, M. A. Federated Learning for Privacy-Preserving Intrusion Detection in Software-Defined Networks. **IEEE Access**, v. 12, p. 69551-69567, 2024. DOI: 10.1109/ACCESS.2024.3395997.

O artigo foi recebido em 18/04/2024, aceito em 28/04/2024 e publicado em 02/05/2024, com versão atual de 23/05/2024 (p. 1/69551). Chamou minha atenção o intervalo de apenas dez dias entre o recebimento e o aceite. A licença é Creative Commons Attribution 4.0, e os autores estão vinculados à Riphah International University (Paquistão), à VSB Technical University of Ostrava (República Tcheca) e à Lebanese American University (Líbano) (p. 1/69551).

## 2. Problema tratado

Os autores partem da constatação de que os sistemas de detecção de intrusão (IDS) para SDN baseados em aprendizado de máquina centralizado precisam reunir os dados de tráfego em um único servidor. Isso expõe informações sensíveis e, quando os donos dos dados se recusam a compartilhar o tráfego, deixa o modelo sem dados de treino (p. 1/69551, resumo; p. 5/69555, seção I.B). Eles também lembram que o controlador SDN é um alvo preferencial, já que seu comprometimento afeta a rede inteira (p. 2/69552).

A lacuna que apontam na literatura é a de que os trabalhos anteriores classificam o tráfego apenas como normal ou ataque, ou tratam de um único tipo de ataque, o que dificulta escolher a mitigação adequada (p. 5/69555; Tabela 1, p. 4/69554).

## 3. Método

A proposta é um IDS multiclasse com aprendizado federado (FL), em que cada contribuinte treina um modelo com os próprios dados e envia apenas os pesos a um servidor de agregação (p. 6/69556, seção I.D; Figura 1). Os procedimentos do contribuinte e do servidor estão nos Algoritmos 1 e 2 (p. 6/69556 e p. 7/69557).

O pré-processamento aparece entre as páginas 7 e 8 (p. 7/69557 e p. 8/69558). Os autores verificaram que não havia valores nulos, removeram 235.973 registros duplicados, codificaram os rótulos com o `LabelEncoder` do scikit-learn e separaram 70% dos dados para treino e 30% para validação, dividindo os 70% igualmente entre os contribuintes. Em seguida aplicaram PCA e descartaram quatro classes de ataque com ocorrência desprezível, chegando a um conjunto de forma (1.957.249, 23).

Toda a simulação rodou em um único computador, com Jupyter, Python, Pandas, NumPy, TensorFlow, Keras e scikit-learn, em uma máquina com 16 GB de RAM, Intel Core i5-5300U de 2,30 GHz e SSD de 256 GB (p. 10/69560, seção III). Entendo, portanto, que os contribuintes foram simulados na mesma máquina, sem distribuição física pela rede.

## 4. Dataset

O conjunto usado é o Edge-IIoTset (FERRAG et al., 2022), referência [14] do artigo (p. 2/69552; p. 16/69566). Segundo os autores, ele tem 61 atributos de entrada e dois atributos-alvo (p. 2/69552). O primeiro, `attack label`, vale 0 para tráfego normal e 1 para intrusão. O segundo, `attack type`, distingue 14 ataques: MITM, Uploading, Ransomware, SQL_injection, Port_Scanning, DDoS_HTTP, DDoS_TCP, Password, Vulnerability_scanner, XSS, Backdoor, Fingerprinting, DDoS_UDP e DDoS_ICMP (p. 2/69552).

Os autores afirmam que o dataset foi gerado em um sistema com camadas SDN, de rede, IoT e de computação de borda (p. 2/69552) e que foi "created using real time SDN traffic" (p. 7/69557). O artigo, no entanto, não lista os 61 atributos nem diz quais sobreviveram ao pré-processamento, já que o PCA os transforma em 23 componentes (p. 8/69558). Também não informa qual arquivo do Edge-IIoTset foi usado. O total final de 1.957.249 registros (p. 8/69558) é compatível com o arquivo `DNN-EdgeIIoT-dataset.csv`, de 2.219.201 linhas (GALAL, 2026, seção 2.2), depois da remoção dos 235.973 duplicados (restariam 1.983.228) e das quatro classes raras. Essa correspondência é uma inferência minha e não consta do artigo.

### 4.1 O que conferi no artigo original do dataset e em fontes secundárias

Referência: FERRAG, M. A.; FRIHA, O.; HAMOUDA, D.; MAGLARAS, L.; JANICKE, H. Edge-IIoTset: A New Comprehensive Realistic Cyber Security Dataset of IoT and IIoT Applications for Centralized and Federated Learning. **IEEE Access**, v. 10, p. 40281-40306, 2022. DOI: 10.1109/ACCESS.2022.3165809. Dados no IEEE DataPort: DOI 10.21227/mbc1-1h68.

Não consegui abrir o texto integral pelo IEEE Xplore nem pelos repositórios institucionais (Napier e ECU), que recusaram o acesso automatizado. Por isso, o que segue vem do resumo e do Readme publicados no IEEE DataPort, da lista de referências de Galal (2026) e de um cabeçalho do CSV redistribuído por terceiros, conforme indico em cada caso.

Pelo resumo do IEEE DataPort, o testbed tem sete camadas (Cloud Computing, Network Functions Virtualization, Blockchain Network, Fog Computing, Software-Defined Networking, Edge Computing e IoT/IIoT Perception), e a camada SDN usa o controlador ONOS. O artigo-base menciona apenas quatro dessas camadas (p. 2/69552), e nenhuma das fontes que consultei nomeia os switches da camada SDN. O mesmo resumo agrupa os 14 ataques em cinco ameaças (DoS/DDoS, coleta de informações, homem no meio, injeção e malware) e explica que os 61 atributos foram escolhidos, por alta correlação, entre 1.176 atributos encontrados em alertas, recursos do sistema, logs e tráfego de rede.

Galal (2026) observa que esses atributos são nomes de campos de protocolo do Wireshark, como `tcp.flags` e `mqtt.topic`, diferentemente de conjuntos como CIC-IoT-2023, TON_IoT e WUSTL-IIoT-2021, que trazem estatísticas de fluxo geradas pelo CICFlowMeter ou pelo Argus. O mesmo autor informa que os subconjuntos curados têm 63 colunas, ou seja, os 61 atributos, `Attack_label` e `Attack_type` com 15 classes (14 ataques e a classe normal) (seção 2.2). Isso resolveu uma dúvida que eu tinha desde a primeira leitura, porque as 11 saídas do modelo de Raza et al. só fazem sentido se a classe normal estiver entre elas (15 − 4 = 11).

Montei a lista dos 61 atributos por protocolo a partir do cabeçalho do CSV redistribuído no repositório GitHub `explainpark101/KU-ML-EndTerm-project`, arquivo `column_data.txt`, e o total coincide com os 61 atributos que os autores informam (p. 2/69552).

| Protocolo | Qtde. | Atributos |
|---|---|---|
| frame | 1 | frame.time |
| ip | 2 | ip.src_host, ip.dst_host |
| arp | 4 | arp.opcode, arp.hw.size, arp.src.proto_ipv4, arp.dst.proto_ipv4 |
| icmp | 4 | icmp.checksum, icmp.seq_le, icmp.transmit_timestamp, icmp.unused |
| tcp | 15 | tcp.ack, tcp.ack_raw, tcp.checksum, tcp.connection.fin, tcp.connection.rst, tcp.connection.syn, tcp.connection.synack, tcp.dstport, tcp.flags, tcp.flags.ack, tcp.len, tcp.options, tcp.payload, tcp.seq, tcp.srcport |
| udp | 3 | udp.port, udp.stream, udp.time_delta |
| http | 9 | http.content_length, http.file_data, http.referer, http.request.full_uri, http.request.method, http.request.uri.query, http.request.version, http.response, http.tls_port |
| dns | 7 | dns.qry.name, dns.qry.name.len, dns.qry.qu, dns.qry.type, dns.retransmission, dns.retransmit_request, dns.retransmit_request_in |
| mqtt | 13 | mqtt.conack.flags, mqtt.conflag.cleansess, mqtt.conflags, mqtt.hdrflags, mqtt.len, mqtt.msg, mqtt.msg_decoded_as, mqtt.msgtype, mqtt.proto_len, mqtt.protoname, mqtt.topic, mqtt.topic_len, mqtt.ver |
| mbtcp | 3 | mbtcp.len, mbtcp.trans_id, mbtcp.unit_id |
| **Total** | **61** | |

O Readme oficial recomenda descartar 15 colunas de identificação e de carga útil, como `frame.time`, `ip.src_host`, `tcp.payload` e `mqtt.msg`, e aplicar codificação one-hot a sete colunas categóricas (passos 4 e 5). O artigo-base não diz se seguiu essa receita e menciona apenas o `LabelEncoder` (p. 8/69558).

Fonte secundária: GALAL, M. M. Provenance, Not Behaviour: A Serialisation Artifact in Edge-IIoTset and a Leakage-Free Benchmark for Precision-Agriculture Intrusion Detection. arXiv:2608.15761v1 [cs.CR], 16 ago. 2026. O trabalho é um preprint ainda sem revisão por pares.

## 5. Algoritmo de FL

O algoritmo é o Federated Averaging (FedAvg) (p. 9/69559, seção II.C.3). O servidor agrega os pesos ponderando cada contribuinte pela sua fração dos dados, `l_p / l`, conforme a Equação 13 (p. 10/69560), e antes disso iguala as dimensões dos pesos preenchendo com zeros (p. 10/69560, seção II.F). A comunicação entre contribuintes e servidor é feita por TCP. Os autores reconhecem que a sobrecarga de comunicação e a latência crescem com o número de clientes e sugerem agregação segura e criptografia (p. 9/69559, seção II.D).

Uma frase da seção II.E ficou marcada na minha leitura: "Controllers and aggregation servers are based on SDN controllers" (p. 9/69559). É a única passagem em que o FL encontra o controlador, e o artigo não explica como esse papel seria exercido.

## 6. Modelo

O classificador é uma rede neural sequencial do TensorFlow com quatro camadas densas de 64, 64, 32 e 11 neurônios, ReLU nas três primeiras e softmax na saída (p. 8/69558). O treino usa Adam com taxa de aprendizado 0,001, perda `categorical_crossentropy`, uma época local por rodada e lote de 64 (p. 8/69558 e p. 9/69559). Os autores contam que chegaram a essa arquitetura por tentativa, já que 32/32 neurônios deram cerca de 80% de acurácia, 64/64 chegaram a 95% e a terceira camada de 32 levou o resultado acima de 98% (p. 8/69558).

## 7. Contribuintes e rodadas

Foram testados 3, 5 e 10 contribuintes com 10, 30 e 50 rodadas globais cada, além de 100 rodadas apenas para o caso de 10 contribuintes (Tabela 2, p. 9/69559). Os autores concluem que o número de contribuintes não altera a acurácia e que 50 a 100 rodadas bastam (p. 9/69559; p. 15/69565).

## 8. Resultados

Na Tabela 2 (p. 9/69559), a acurácia global varia entre 98,16% (10 contribuintes, 10 rodadas) e 98,65% (3 contribuintes, 30 rodadas), e a perda global fica entre 0,031 e 0,044. A Tabela 3 (p. 14/69564) traz sete métricas do melhor caso:

| Métrica | Valor |
|---|---|
| Accuracy | 0,9865 |
| Precision (micro) | 0,9863 |
| Precision (weighted) | 0,9864 |
| Recall (micro) | 0,9863 |
| Recall (weighted) | 0,9863 |
| F1 (micro) | 0,9863 |
| F1 (weighted) | 0,9864 |

A Tabela 4 (p. 14/69564), intitulada "Results of centralized IDS", mostra cinco contribuintes treinados de forma independente, cada um só com a própria partição, com acurácias de 0,7845, 0,7843, 0,7846, 0,7836 e 0,7744. No texto, os autores comparam o melhor desses valores, 78,46%, com os 98,65% do FL (p. 13/69563). A Tabela 5 (p. 15/69565) compara o trabalho com a literatura em técnica, preservação de privacidade, acurácia e número de classes, e as Figuras 3 a 12 (p. 11/69561 a p. 14/69564) mostram as curvas de perda e acurácia por rodada.

## 9. Limitações

### 9.1 As que os autores declaram

Os autores reconhecem a heterogeneidade dos dispositivos em processamento, memória e banda (p. 15/69565, seção IV.A), a sobrecarga de comunicação e a latência na troca de atualizações (p. 9/69559; p. 15/69565) e a possibilidade de que clientes e servidor sejam atacados (p. 9/69559). Como trabalho futuro, mencionam apenas explorar outros datasets e incluir mais classes (p. 16/69566, seção VI).

### 9.2 As que observei na leitura

O primeiro ponto que me incomodou foi a linha de base. A tabela chamada "centralized IDS" treina cada contribuinte apenas com sua partição local (p. 13/69563), e em nenhum momento aparece um modelo treinado com todos os dados reunidos, que seria a comparação natural com o FL. A meu ver, a diferença de 78% para 98% mostra o ganho de combinar vários clientes, e o custo da privacidade, isto é, o quanto o FL perde em relação a um modelo com todos os dados, continua desconhecido.

Também chamou minha atenção a divisão igual dos dados entre os contribuintes (p. 8/69558), que produz partições IID. O artigo não testa dados não IID, que seriam o caso esperado quando domínios diferentes observam tráfegos diferentes.

A conclusão fala em "real-time threat detection" (p. 16/69566), mas não encontrei nenhuma medida de tempo de detecção, latência de inferência ou custo de comunicação. Tampouco há experimento em rede SDN real ou emulada, pois não aparecem controlador, switches, OpenFlow, Mininet ou tráfego ao vivo, e toda a avaliação é offline sobre o dataset (p. 10/69560).

Anotei ainda algumas inconsistências de texto. A perda máxima aparece como "0.44" no texto (p. 13/69563) e como 0,044 na Tabela 2 (p. 9/69559), há um valor escrito "0.98.6%" (p. 13/69563), e o texto fala em "11 types of important attacks" (p. 5/69555), quando a saída tem 11 neurônios e a conta só fecha com a classe normal incluída (15 classes menos as 4 removidas, p. 2/69552 e p. 8/69558). O artigo também não justifica o número de componentes do PCA nem informa a variância explicada (p. 8/69558).

Por fim, encontrei o trabalho de Galal (2026), que relata um artefato nos subconjuntos curados do Edge-IIoTset. Em quatro colunas categóricas, o valor de preenchimento aparece como "0" no tráfego normal e como "0.0" no tráfego de ataque, e essa grafia sozinha separa as duas classes com acurácia de 1,0000. Segundo o autor, parte dos desempenhos acima de 99% da literatura reflete a origem do arquivo, sem relação com o comportamento da rede. Como Raza et al. usam `LabelEncoder` (p. 8/69558), que daria códigos diferentes a "0" e "0.0", o risco existe, mas eles não publicam o código nem a lista de colunas, e não consigo afirmar se o resultado foi afetado. Trato o ponto como risco, já que o trabalho de Galal ainda não passou por revisão por pares.

## 10. Como o artigo obtém os dados e o que o OpenFlow oferece

### 10.1 Origem dos dados no artigo

Os autores não capturam tráfego. Eles usam o Edge-IIoTset pronto, produzido por terceiros (p. 2/69552), e o pipeline começa em um arquivo tabular que passa por limpeza, codificação, PCA e treino (Figura 2, p. 7/69557). O artigo descreve os 61 atributos apenas como "traffic data" (p. 2/69552). Pelas fontes da seção 4.1, eles são campos de protocolo extraídos pacote a pacote no padrão do Wireshark (GALAL, 2026) e cobrem cabeçalhos IP, ARP, ICMP, TCP e UDP e protocolos de aplicação como HTTP, DNS, MQTT e Modbus/TCP.

### 10.2 O que o OpenFlow 1.3 entrega ao controlador

A especificação OpenFlow 1.3 (OPEN NETWORKING FOUNDATION, 2012) define, entre outros, os seguintes dados:

| Origem | Dados |
|---|---|
| Estatísticas de fluxo (`OFPMP_FLOW`) | `packet_count`, `byte_count`, `duration_sec`, `duration_nsec`, `priority` e os campos de match da regra |
| Estatísticas de porta (`OFPMP_PORT_STATS`) | `rx/tx_packets`, `rx/tx_bytes`, `rx/tx_dropped`, `rx/tx_errors`, `rx_frame_err`, `rx_over_err`, `rx_crc_err`, `collisions` e duração |
| Campos de match (OXM) | entre outros, `ipv4_src`, `ipv4_dst`, `ip_proto`, `tcp_src`, `tcp_dst`, `udp_src`, `udp_dst`, `arp_op`, `arp_spa` e `arp_tpa`, que só aparecem nas estatísticas se a regra instalada pelo controlador casar por eles |

O monitor que implementei coleta `packet_count` e `byte_count` por fluxo, os seis contadores de porta pedidos no enunciado e a vazão derivada, e instala regras que casam IP, protocolo e portas de transporte (`src/monitor_traffic.py`, função `_monta_match`).

### 10.3 Onde os dois conjuntos se encontram

Cruzei a lista da seção 4.1 com os campos do OpenFlow 1.3. A contagem abaixo é minha.

| Atributo Edge-IIoTset | Equivalente OpenFlow 1.3 | Disponível no meu monitor |
|---|---|---|
| ip.src_host, ip.dst_host | match `ipv4_src`, `ipv4_dst` | sim |
| tcp.srcport, tcp.dstport | match `tcp_src`, `tcp_dst` | sim |
| udp.port | match `udp_src`, `udp_dst` | sim |
| arp.opcode, arp.src.proto_ipv4, arp.dst.proto_ipv4 | match `arp_op`, `arp_spa`, `arp_tpa` | não, porque o monitor casa ARP apenas por L2 |
| tcp.flags e demais campos TCP | sem campo de match padrão no OpenFlow 1.3; `OXM_OF_TCP_FLAGS` passou a ser padrão no OpenFlow 1.5 (especificação 1.5.1, seção 7.2.3.8 e apêndice B.19.7) | não |
| http.\*, dns.\*, mqtt.\*, mbtcp.\*, icmp.\*, tcp.payload, frame.time | nenhum; exigiriam Packet-In ou espelhamento com inspeção de pacotes | não |
| (nenhum atributo) | `packet_count`, `byte_count`, duração, contadores de porta | sim |

Dos 61 atributos, só 8 têm correspondente no OpenFlow 1.3, e todos são identificadores de cabeçalho. Sete deles (ip.src_host, ip.dst_host, arp.src.proto_ipv4, arp.dst.proto_ipv4, tcp.srcport, tcp.dstport e udp.port) estão entre as 15 colunas que o Readme oficial manda descartar antes do treino (passo 4), e, seguindo essa receita, sobra apenas `arp.opcode` em comum. No sentido inverso, os contadores agregados que o Traffic Monitor produz não têm correspondente entre os atributos do dataset.

### 10.4 O que isso significa para o meu trabalho

Saí dessa comparação convencido de que o modelo de Raza et al., da forma como foi publicado, não pode ser alimentado pelo Traffic Monitor, porque os dois espaços de atributos praticamente não se sobrepõem. Uma integração viável precisaria de um modelo treinado com atributos derivados dos contadores OpenFlow, como vazão por fluxo e por porta, variação dos contadores, razão entre bytes e pacotes, número de fluxos novos por intervalo e taxa de Packet-In. A estrutura federada (FedAvg, partição horizontal e um contribuinte por domínio SDN) pode ser mantida.

A frase sobre controladores e servidores de agregação (p. 9/69559) é o único ponto de contato explícito entre o FL e a SDN no artigo, e a arquitetura em três camadas que proponho na análise da Trilha B procura preencher esse espaço. Deixo registrado que meus experimentos validam a coleta de telemetria no Mininet e não validam detecção de ataques, e o artigo SBC precisa dizer isso com clareza.

### 10.5 Referências desta seção

- OPEN NETWORKING FOUNDATION. **OpenFlow Switch Specification**, Version 1.3.0 (Wire Protocol 0x04), ONF TS-006, 25 jun. 2012. Conferi o número e a data na biblioteca técnica da ONF.
- FERRAG et al. (2022) e GALAL (2026), conforme a seção 4.1.
