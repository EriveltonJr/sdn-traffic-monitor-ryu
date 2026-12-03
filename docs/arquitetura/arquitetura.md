# Arquitetura proposta em três camadas

![Arquitetura proposta em três camadas](arquitetura.png)

Este diagrama mostra como imagino a integração do meu Traffic Monitor com o IDS federado de Raza et al. (2024). Usei a cor de cada bloco para indicar sua origem, com cinza para o que vem do artigo-base, azul para o que implementei e medi no Mininet e laranja para o que é proposta minha e ainda não foi implementado. As setas laranja tracejadas também são proposta. A figura está em [arquitetura.png](arquitetura.png) e em PDF vetorial em [arquitetura.pdf](arquitetura.pdf), que é a versão que uso no artigo SBC.

Para quem prefere ver o diagrama renderizado direto no GitHub, mantenho também esta versão em Mermaid.

```mermaid
flowchart TB
  subgraph APP["Aplicação"]
    EDGE["Dados de tráfego (Edge-IIoTset)<br/>61 atributos por pacote (p. 2)"]:::artigo
    TRE["Treino local offline<br/>Alg. 1 (p. 6), por contribuinte"]:::artigo
    OUT["Outros participantes<br/>3, 5 ou 10 (Tab. 2, p. 9)"]:::artigo
    AGG["Agregador FedAvg<br/>Eq. 13 (p. 10)"]:::artigo
    PAI["Painel de alertas<br/>eventos por domínio"]:::proposta
  end
  subgraph CTRL["Controle SDN"]
    MON["Ryu + Traffic Monitor<br/>polling de 2 s ou 10 s"]:::feito
    COL["Coleta de estatísticas<br/>fluxos e portas (CSV, REST)"]:::feito
    EXT["Extração de atributos<br/>vazão, bytes/pacote, Packet-In"]:::proposta
    DET["Detector local (ANN)<br/>treino e inferência no domínio"]:::proposta
    MIT["Decisão de mitigação<br/>descarta ou limita (meter)"]:::proposta
  end
  subgraph DADOS["Dados"]
    OVS["Open vSwitch s1<br/>OpenFlow 1.3"]:::feito
    HOSTS["Hosts h1, h2, h3<br/>Mininet, enlaces de 20 Mbit/s"]:::feito
  end
  EDGE --> TRE
  TRE -- "parâmetros" --> AGG
  OUT -- "parâmetros" --> AGG
  AGG -- "modelo global" --> OUT
  HOSTS -- "tráfego TCP, UDP e ICMP" --- OVS
  OVS -- "Stats Reply, Packet-In" --> MON
  MON -- "Stats Request, Flow-Mod" --> OVS
  MON --> COL
  COL -.-> EXT
  EXT -.-> DET
  DET -. "parâmetros locais" .-> AGG
  AGG -. "modelo global" .-> DET
  DET -.-> MIT
  MIT -. "alerta" .-> PAI
  MIT -. "regra de descarte ou limitação (Flow-Mod)" .-> OVS
  classDef artigo fill:#eeeeee,stroke:#808080
  classDef feito fill:#e8f1fd,stroke:#2f7bd0
  classDef proposta fill:#fdf0e6,stroke:#f07c2c
```

## De onde vem cada componente

| Componente | Camada | Origem | Situação |
|---|---|---|---|
| Hosts e Open vSwitch no Mininet | dados | enunciado da disciplina | implementado e medido |
| Ryu com Traffic Monitor (`src/monitor_traffic.py`) | controle | livro do Ryu, capítulo Traffic Monitor, com as extensões que fiz | implementado e medido |
| Coleta de estatísticas de fluxos e portas em CSV e API REST | controle | extensão minha do Traffic Monitor | implementado e medido |
| Extração de atributos a partir dos contadores | controle | proposta minha | não implementado |
| Detector local (ANN) no domínio SDN | controle | papel do contribuinte no Algoritmo 1 do artigo (p. 6/69556); a hospedagem junto ao controlador é proposta minha | não implementado |
| Decisão de mitigação por Flow-Mod com descarte ou meter | controle | proposta minha | não implementado |
| Dados de tráfego (Edge-IIoTset) | aplicação | artigo-base (p. 2/69552 e p. 8/69558) e Ferrag et al. (2022) | usada pelos autores, não por mim |
| Treino local offline | aplicação | artigo-base, Algoritmo 1 (p. 6/69556) | feito pelos autores, não por mim |
| Outros participantes | aplicação | artigo-base, Tabela 2 (p. 9/69559) | não implementado |
| Agregador FedAvg | aplicação | artigo-base, Equação 13 (p. 10/69560) | não implementado |
| Painel de alertas | aplicação | proposta minha | não implementado |

## Como imagino o funcionamento

O Open vSwitch mantém os contadores de cada regra e de cada porta, e o Traffic Monitor os coleta a cada intervalo com `OFPFlowStatsRequest` e `OFPPortStatsRequest`, gravando as séries em CSV e expondo a última coleta na API REST. Essa é a parte que validei nos experimentos.

Daqui em diante a descrição é proposta. A extração de atributos transformaria as séries em vetores por intervalo, como vazão por fluxo e por porta, razão entre bytes e pacotes, número de fluxos novos e taxa de Packet-In. Esses atributos ocupariam o lugar dos 61 campos do Edge-IIoTset, que o OpenFlow 1.3 não fornece (ver a seção 10 da [ficha do artigo](../artigo-base/ficha-do-artigo.md)). O detector local treinaria a ANN com os vetores do próprio domínio e enviaria só os parâmetros ao agregador FedAvg, que devolveria o modelo global a todos os participantes, como no artigo (p. 6/69556 e p. 10/69560). Com o modelo global em mãos, o detector classificaria cada intervalo, e uma classe de ataque levaria a decisão de mitigação a instalar no switch uma regra de descarte ou de limitação por meter, enviando também um alerta ao painel.

O rótulo "os dados de cada domínio permanecem locais" resume a premissa do aprendizado federado que mantive na proposta, pois só parâmetros sobem ao agregador. Os blocos cinza da camada de aplicação lembram que, no artigo, o modelo foi treinado offline sobre a base pronta, sem passar por nenhum controlador. A frase "Controllers and aggregation servers are based on SDN controllers" (p. 9/69559) é o único ponto em que os autores aproximam o FL do controlador, e foi a partir dela que desenhei a camada de controle.
