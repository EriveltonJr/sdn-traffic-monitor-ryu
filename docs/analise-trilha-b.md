# Análise crítica (Trilha B)

Artigo analisado: RAZA, M.; SAEED, M. J.; RIAZ, M. B.; SATTAR, M. A. Federated Learning for Privacy-Preserving Intrusion Detection in Software-Defined Networks. IEEE Access, v. 12, p. 69551-69567, 2024. DOI: 10.1109/ACCESS.2024.3395997.

Sigo aqui a mesma convenção de páginas da [ficha do artigo](artigo-base/ficha-do-artigo.md), `p. X/Y`, com X igual à página do PDF e Y à paginação da revista. Os caminhos `figs/...` e `results/...` indicam os gráficos e as tabelas que gerei nos meus experimentos.

## 1. O que meus experimentos sustentam e o que não sustentam

Antes de entrar na análise, quero deixar claro o alcance dos experimentos. Medi a telemetria do Traffic Monitor (Ryu, OpenFlow 1.3, Open vSwitch e Mininet) em dois cenários de tráfego, baseline e anomalia, com três repetições cada, e fiz uma execução extra com polling de 10 s. Com isso consigo mostrar o que o controlador enxerga, com que resolução no tempo e quanto isso custa no canal de controle. Não reproduzi o modelo de Raza et al. nem avaliei detecção de ataques, e a integração entre o monitor e o IDS federado que descrevo na seção 2 é uma proposta conceitual.

Ao longo do texto uso a expressão telemetria por polling para a coleta em que o controlador pede periodicamente as estatísticas ao switch. A expressão é minha, mas o mecanismo é o mesmo do OpenNetMon (VAN ADRICHEM; DOERR; KUIPERS, 2014) e do PayLess (CHOWDHURY et al., 2014), que consultam periodicamente as estatísticas de switches OpenFlow.

## 2. A arquitetura que proponho

![Arquitetura proposta em três camadas](arquitetura/arquitetura.png)

A figura está em [arquitetura/arquitetura.png](arquitetura/arquitetura.png) e em PDF vetorial para o artigo, e há uma versão em Mermaid em [arquitetura/arquitetura.md](arquitetura/arquitetura.md). Organizei o sistema em três camadas e usei a cor de cada bloco para indicar sua origem, com cinza para o que vem do artigo, azul para o que implementei e medi e laranja para o que é proposta minha.

Na camada de dados estão os hosts e o Open vSwitch no Mininet, com enlaces de 20 Mbit/s, e o switch mantém os contadores por regra e por porta. Essa parte foi implementada e medida. Na camada de controle, que imagino replicada em cada domínio SDN, o Ryu com o Traffic Monitor faz a coleta de estatísticas de fluxos e portas e as grava em CSV e na API REST, o que também está implementado. A partir daí entram os blocos propostos. A extração de atributos transforma as séries em vetores por intervalo, o detector local (ANN) treina com os dados do domínio e classifica o tráfego, e a decisão de mitigação instala no switch uma regra de descarte ou de limitação por meter. Na camada de aplicação ficam os dados do Edge-IIoTset, o treino local offline, os outros participantes e o agregador FedAvg, que vêm do artigo (Algoritmo 1, p. 6/69556; Tabela 2, p. 9/69559; Equação 13, p. 10/69560), e, como proposta minha, um painel que recebe os alertas de cada domínio. Entre o detector e o agregador circulam só os parâmetros locais e o modelo global, de modo que os dados de cada domínio permanecem locais.

O artigo diz apenas que "Controllers and aggregation servers are based on SDN controllers" (p. 9/69559), sem explicar como o controlador participa. Desenhei a arquitetura justamente para preencher esse espaço, e a tabela em [arquitetura/arquitetura.md](arquitetura/arquitetura.md) mostra a origem de cada componente.

## 3. Pontos fortes

### F1. A privacidade combina bem com redes de vários domínios

No FL do artigo, cada contribuinte treina com os próprios dados e envia apenas os pesos ao servidor (p. 6/69556, Figura 1), que os combina pela média ponderada da Equação 13 (p. 10/69560), seguindo o FedAvg de McMahan et al. (2017). Em SDN, vejo uma correspondência direta com controladores de organizações diferentes que não podem trocar registros de tráfego, que é exatamente o problema que motiva o artigo (p. 1/69551 e p. 5/69555). Na arquitetura que proponho, as séries do Traffic Monitor (`results/*_flows.csv` e `results/*_ports.csv`) ficam no domínio que as coletou, e só os parâmetros do modelo saem dele.

### F2. Classificação multiclasse com desempenho estável

O modelo distingue 11 classes (p. 8/69558), enquanto a maior parte dos trabalhos reunidos na Tabela 1 trata só de detecção binária ou de um único ataque (p. 4/69554 e p. 5/69555). A acurácia global fica entre 98,16% e 98,65% com 3, 5 ou 10 contribuintes (Tabela 2, p. 9/69559), e o F1 ponderado chega a 0,9864 (Tabela 3, p. 14/69564). Essa estabilidade sugere que a entrada de novos domínios não degrada o modelo, ao menos na partição IID usada pelos autores, ressalva que discuto em P2. Concordo com os autores quando dizem que saber o tipo do ataque é o que permite escolher uma mitigação específica (p. 5/69555).

### F3. O modelo é leve e a configuração está bem descrita

A rede tem quatro camadas densas de 64, 64, 32 e 11 neurônios, treinadas com Adam, taxa de aprendizado 0,001, lote 64 e uma época local por rodada (p. 8/69558 e p. 9/69559), e tudo rodou em um notebook com Core i5-5300U e 16 GB de RAM (p. 10/69560). Como o artigo não informa o tamanho das atualizações, fiz essa conta eu mesmo. Com 23 entradas após o PCA (p. 8/69558), o modelo tem 8.139 parâmetros, o que dá cerca de 32,6 kB em ponto flutuante de 32 bits. Para ter uma referência, as mensagens de estatísticas do meu monitor ocuparam entre 675 e 797 B/s com polling de 2 s (`results/resumo_controle.csv`), de modo que uma atualização de pesos equivale a uns 43 s desse tráfego. Por essa ordem de grandeza, a banda não seria obstáculo para hospedar o detector local junto ao controlador.

### F4. A base é pública e o testbed inclui SDN

O Edge-IIoTset é público (DOI 10.21227/mbc1-1h68), reúne 14 tipos de ataque em cinco categorias de ameaça e foi gerado em um testbed de sete camadas, uma delas SDN com o controlador ONOS (FERRAG et al., 2022; p. 2/69552). Por ser aberta, a base permite que outros grupos repitam o treino, desde que conheçam o pré-processamento exato, o que não é o caso hoje (ver P4).

## 4. Pontos fracos

### P1. Não há SDN no experimento, e os atributos não conversam com o OpenFlow

Toda a avaliação é offline, sobre um arquivo tabular processado em Jupyter (Figura 2, p. 7/69557; p. 10/69560), sem controlador, switch, OpenFlow ou tráfego ao vivo. O título promete um IDS para SDN, mas, olhando o pipeline, nada nele depende de um elemento SDN.

O que mais me chamou a atenção, porém, foi o tipo de dado. Os 61 atributos do Edge-IIoTset são campos de protocolo extraídos pacote a pacote no padrão do Wireshark (GALAL, 2026). Quando cruzei essa lista com o OpenFlow 1.3 (seção 10 da ficha), encontrei apenas 8 atributos com correspondente nos campos de match, e 7 deles estão entre as colunas que o próprio Readme do dataset manda descartar. Chamo essa falta de sobreposição de lacuna de atributos, expressão minha. Nos meus experimentos ficou claro o que o controlador de fato recebe, que são contadores agregados de bytes e pacotes por regra e por porta (`figs/baseline_1_vazao_portas.png`, `figs/baseline_1_pacotes_fluxos.png`). Esses contadores medem o quadro Ethernet inteiro, e por isso a vazão vista pelo Ryu fica acima da reportada pelo iperf na razão de cerca de 1514/1448 ≈ 1,045 (`figs/baseline_1_iperf_vs_ryu.png`). Nenhum campo de aplicação (HTTP, DNS, MQTT, Modbus) chega ao controlador, e mesmo as flags TCP só se tornaram campo de match padrão no OpenFlow 1.5 (ONF, 2015).

### P2. A linha de base é frágil e os dados são IID

A Tabela 4, chamada "Results of centralized IDS", treina cada contribuinte apenas com sua partição local e obtém acurácias de 0,7744 a 0,7846 (p. 13/69563 e p. 14/69564). Senti falta de um modelo treinado com todos os dados reunidos, que seria a comparação natural com o FL. Do jeito que está, a diferença entre 78% e 98% mede o ganho de juntar contribuintes, e o custo da privacidade fica sem resposta.

Além disso, os 70% de treino foram divididos igualmente entre os contribuintes (p. 8/69558), o que gera partições independentes e identicamente distribuídas (IID). Zhao et al. (2018) mostraram que o FedAvg perde acurácia quando as partições não são IID. Em domínios SDN diferentes, cada controlador vê um perfil próprio de aplicações e de ataques, e essa situação, que considero a mais realista, não foi avaliada.

### P3. O artigo promete tempo real sem medir tempo

A conclusão menciona "real-time threat detection" (p. 16/69566), mas não encontrei nenhuma medida de latência de inferência, tempo de detecção ou custo de comunicação. Meus experimentos indicam que, com telemetria por polling, o intervalo de coleta impõe um piso ao tempo de detecção. Com polling de 2 s, o patamar de cerca de 13,6 Mbit/s da rajada UDP apareceu na porta 3 entre 2,7 e 4,2 s depois do início da rajada nas três repetições (`figs/anomalia_1_vazao_portas.png`, `figs/anomalia_repeticoes_porta1_rx.png`), considerando que o carimbo de tempo do iperf tem resolução de 1 s. Com polling de 10 s, as amostras passaram a misturar fases distintas, e a fase de 10 s só com TCP ficou sem nenhuma amostra inteira (`figs/comparacao_intervalo_polling.png`, `results/resumo_agregado.csv`). Em contrapartida, baixar o intervalo de 10 s para 2 s multiplicou por cerca de 5,4 o tráfego de estatísticas, que passou de 139 B/s para 675 a 797 B/s com apenas três fluxos ativos (`results/resumo_controle.csv`).

Esse compromisso entre resolução e sobrecarga já é conhecido na literatura de monitoramento SDN (VAN ADRICHEM; DOERR; KUIPERS, 2014; CHOWDHURY et al., 2014), e penso que deveria acompanhar qualquer afirmação de tempo real.

### P4. É difícil reproduzir o trabalho

O artigo não publica código, não informa qual arquivo do Edge-IIoTset foi usado nem quais colunas foram mantidas, e não justifica os 23 componentes do PCA nem a variância explicada (p. 8/69558). Encontrei também inconsistências no texto, como a perda máxima de "0.44" (p. 13/69563) contra 0,044 na Tabela 2 (p. 9/69559) e o valor "0.98.6%" (p. 13/69563). Há ainda o artefato relatado por Galal (2026), segundo o qual a grafia do valor de preenchimento em colunas categóricas separa ataque de tráfego normal nos subconjuntos curados do Edge-IIoTset. O `LabelEncoder` usado pelos autores (p. 8/69558) preservaria esse artefato, mas, sem o código, não consigo afirmar se o resultado foi afetado. Como o trabalho de Galal ainda é um preprint sem revisão por pares, trato o ponto como risco.

### P5. A segurança do próprio FL fica para depois

Os autores reconhecem que clientes e servidor podem ser atacados e que a comunicação acontece por TCP, e sugerem agregação segura e criptografia como trabalho futuro (p. 9/69559). Nenhuma dessas defesas é avaliada. Em SDN, isso me preocupa, porque o servidor de agregação passa a ser mais um ponto crítico ao lado do controlador, que os próprios autores apontam como alvo preferencial (p. 2/69552).

## 5. Telemetria SDN e monitoramento tradicional

Para situar o Traffic Monitor, eu o comparei com as abordagens tradicionais de monitoramento. A tabela resume o que encontrei nas especificações e o que medi.

| Abordagem | Coleta | Granularidade | Dados disponíveis | Atraso até o coletor | Sobrecarga | Atuação sobre o tráfego |
|---|---|---|---|---|---|---|
| SNMP com IF-MIB | consulta periódica do gerente ao agente | interface | octetos, pacotes, erros e descartes por interface, com contadores de 64 bits (`ifHCInOctets`) | intervalo de consulta | proporcional ao número de objetos consultados | nenhuma pelo protocolo de monitoramento |
| NetFlow v9 e IPFIX | exportação pelo equipamento | fluxo, com chave definida por template | chave do fluxo, bytes, pacotes, instantes de início e fim, flags TCP acumuladas | expiração do registro no cache do exportador | cache no equipamento e exportação dos registros | nenhuma |
| sFlow | exportação de amostras | pacote amostrado (1 em N) e contadores de interface | cabeçalho do pacote amostrado e contadores | contínuo para amostras; periódico para contadores | proporcional à taxa de amostragem; valores estimados | nenhuma |
| Sondas dedicadas (espelhamento ou TAP) | captura do tráfego copiado | pacote completo | todos os campos, inclusive de aplicação | depende do processamento da sonda | equipamento e armazenamento dedicados | em geral nenhuma; depende do fornecedor |
| OpenFlow 1.3 com Traffic Monitor | consulta periódica do controlador ao switch | regra de fluxo (match escolhido pelo controlador) e porta | bytes, pacotes e duração por regra; contadores por porta | intervalo de polling (2 s ou 10 s nos experimentos) | medida: 675 a 797 B/s com 2 s e 139 B/s com 10 s | o mesmo controlador instala, altera e remove regras com Flow-Mod |

As fontes são o SNMP (HARRINGTON; PRESUHN; WIJNEN, 2002) e a IF-MIB (McCLOGHRIE; KASTENHOLZ, 2000), o NetFlow v9 (CLAISE, 2004), o IPFIX (CLAISE; TRAMMELL; AITKEN, 2013) e seu modelo de informação, onde está o elemento `tcpControlBits` (CLAISE; TRAMMELL, 2013), o sFlow (PHAAL; PANCHEN; McKEE, 2001) e o OpenFlow 1.3 (ONF, 2012). Os valores de sobrecarga do OpenFlow são os que medi, e a linha das sondas descreve a técnica de forma genérica, sem me referir a nenhum produto.

Os experimentos me levaram a três observações sobre essa comparação. A primeira é que, em SDN, a granularidade é definida por software. O switch de aprendizagem original do Ryu casa apenas a porta de entrada e os endereços MAC, e com ele o monitor veria um único fluxo por par de hosts e sentido. Quando incluí IP, protocolo e portas no match (`src/monitor_traffic.py`), o mesmo switch passou a separar os fluxos TCP e UDP (`figs/baseline_1_iperf_vs_ryu.png`), algo que no SNMP é impossível, porque a granularidade é fixa por interface, e que no NetFlow e no IPFIX depende da configuração do exportador.

A segunda é que os dados do OpenFlow 1.3 são mais pobres que os das sondas e do IPFIX. O controlador recebe contadores agregados e não recebe flags TCP nem campos de aplicação, que o IPFIX (`tcpControlBits`) e as sondas fornecem. A lacuna de atributos de P1 nasce dessa diferença, já que o Edge-IIoTset foi montado com dados do tipo que uma sonda captura.

A terceira é que medição e atuação dividem o mesmo canal. O Traffic Monitor consulta o switch pelo mesmo canal que transporta Packet-In e Flow-Mod, e em cada execução contei de 55 a 58 Packet-In e de 27 a 30 Flow-Mod (`results/resumo_controle.csv`). Isso permite fechar o ciclo entre detecção e mitigação sem nenhum sistema adicional, mas faz a telemetria concorrer com o controle à medida que crescem o número de regras e a frequência de polling.

## 6. Síntese

Saio desta análise com a impressão de que o artigo entrega um IDS federado multiclasse leve e de bom desempenho, mas deixa a ligação com SDN apenas declarada. Meus experimentos mostram que um controlador Ryu obtém contadores por fluxo e por porta com boa concordância com o iperf e com pouco custo no canal de controle, só que em um espaço de atributos diferente do usado no treino do modelo. A integração que proponho mantém a estrutura federada do artigo e troca os atributos do Edge-IIoTset por atributos derivados dos contadores OpenFlow. Para isso, seria preciso montar um novo conjunto de dados rotulado, coletado no próprio plano de controle, e avaliar o tempo de detecção levando em conta o intervalo de polling.

## Referências

CHOWDHURY, S. R.; BARI, M. F.; AHMED, R.; BOUTABA, R. PayLess: A low cost network monitoring framework for Software Defined Networks. In: IEEE Network Operations and Management Symposium (NOMS), 2014, Cracóvia. DOI: 10.1109/NOMS.2014.6838227.

CLAISE, B. (Ed.). Cisco Systems NetFlow Services Export Version 9. RFC 3954, out. 2004. DOI: 10.17487/RFC3954.

CLAISE, B.; TRAMMELL, B. (Eds.). Information Model for IP Flow Information Export (IPFIX). RFC 7012, set. 2013. DOI: 10.17487/RFC7012.

CLAISE, B.; TRAMMELL, B.; AITKEN, P. (Eds.). Specification of the IP Flow Information Export (IPFIX) Protocol for the Exchange of Flow Information. RFC 7011 (STD 77), set. 2013. DOI: 10.17487/RFC7011.

FERRAG, M. A.; FRIHA, O.; HAMOUDA, D.; MAGLARAS, L.; JANICKE, H. Edge-IIoTset: A New Comprehensive Realistic Cyber Security Dataset of IoT and IIoT Applications for Centralized and Federated Learning. IEEE Access, v. 10, p. 40281-40306, 2022. DOI: 10.1109/ACCESS.2022.3165809.

GALAL, M. M. Provenance, Not Behaviour: A Serialisation Artifact in Edge-IIoTset and a Leakage-Free Benchmark for Precision-Agriculture Intrusion Detection. arXiv:2608.15761, 2026. Preprint.

HARRINGTON, D.; PRESUHN, R.; WIJNEN, B. An Architecture for Describing Simple Network Management Protocol (SNMP) Management Frameworks. RFC 3411 (STD 62), dez. 2002. DOI: 10.17487/RFC3411.

McCLOGHRIE, K.; KASTENHOLZ, F. The Interfaces Group MIB. RFC 2863, jun. 2000. DOI: 10.17487/RFC2863.

McMAHAN, B.; MOORE, E.; RAMAGE, D.; HAMPSON, S.; AGÜERA Y ARCAS, B. Communication-Efficient Learning of Deep Networks from Decentralized Data. In: International Conference on Artificial Intelligence and Statistics (AISTATS), 2017. Proceedings of Machine Learning Research, v. 54, p. 1273-1282.

OPEN NETWORKING FOUNDATION. OpenFlow Switch Specification, Version 1.3.0 (Wire Protocol 0x04). ONF TS-006, 25 jun. 2012.

OPEN NETWORKING FOUNDATION. OpenFlow Switch Specification, Version 1.5.1 (Protocol version 0x06). ONF TS-025, mar. 2015.

PHAAL, P.; PANCHEN, S.; McKEE, N. InMon Corporation's sFlow: A Method for Monitoring Traffic in Switched and Routed Networks. RFC 3176, set. 2001. DOI: 10.17487/RFC3176.

RAZA, M.; SAEED, M. J.; RIAZ, M. B.; SATTAR, M. A. Federated Learning for Privacy-Preserving Intrusion Detection in Software-Defined Networks. IEEE Access, v. 12, p. 69551-69567, 2024. DOI: 10.1109/ACCESS.2024.3395997.

VAN ADRICHEM, N. L. M.; DOERR, C.; KUIPERS, F. A. OpenNetMon: Network monitoring in OpenFlow Software-Defined Networks. In: IEEE Network Operations and Management Symposium (NOMS), 2014, Cracóvia. DOI: 10.1109/NOMS.2014.6838228.

ZHAO, Y.; LI, M.; LAI, L.; SUDA, N.; CIVIN, D.; CHANDRA, V. Federated Learning with Non-IID Data. arXiv:1806.00582, 2018.
