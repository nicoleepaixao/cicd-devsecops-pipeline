<!-- curso: Nicloud · Segurança na entrega de software -->
# Módulo 1 – Uma esteira DevSecOps, portão por portão

## Objetivos de aprendizagem

Neste módulo, você vai aprender a:

- Explicar o que é **shift-left** e por que um portão no começo da esteira custa menos que um alerta em produção.
- Diferenciar **SAST**, **SCA** e **DAST**, dizendo o que cada um enxerga e o que não enxerga.
- Varrer o histórico do Git atrás de segredos e explicar por que apagar o arquivo não resolve.
- Escrever e testar regras próprias de Semgrep e políticas OPA com Conftest.
- Endurecer uma imagem de container e um Deployment do Kubernetes.
- Gerar um **SBOM** e assinar a imagem com cosign sem guardar nenhuma chave.
- Fixar versões de actions e imagens para que ninguém troque o que roda na esteira.

## Arquitetura

O desenvolvedor faz push ou abre um pull request. Cinco portões rodam em paralelo; só se todos passarem a imagem é construída, testada e, no `main`, publicada e assinada.

![](arquitetura.png)

## Shift-left e portões

<u>**Shift-left**</u> é trazer a verificação de segurança para o começo do ciclo, onde corrigir é barato. Uma senha no código pega no pull request custa um commit. A mesma senha descoberta depois de seis meses em produção custa trocar a credencial, investigar quem usou e explicar para o cliente.

Um <u>**portão**</u> (gate) é uma etapa que **bloqueia** a esteira quando acha um problema. Ferramenta que só gera relatório e nunca falha vira ruído: ninguém lê. Por isso cada etapa deste repositório tem uma regra clara do que bloqueia, listada na tabela do README.

### Exemplo: a ordem dos portões neste repo

Arquivo `.github/workflows/devsecops.yml`. O build só começa quando os cinco primeiros jobs passaram:

```yaml
build:
  name: "6 · Build"
  needs: [secrets, sast, tests, policy, sca]
```

Os portões 1 a 5 rodam em paralelo, então a esteira leva o tempo do mais lento, não a soma de todos.

## Segredos no histórico do Git

O Git guarda **todas** as versões de todos os arquivos. Se alguém commitou uma chave e apagou no commit seguinte, a chave continua lá, a um `git log -p` de distância. Por isso o scanner precisa olhar o <u>**histórico**</u>, não só os arquivos de hoje.

### Exemplo: TruffleHog neste repo

```yaml
- uses: actions/checkout@3d3c42e5... # v7.0.1
  with:
    fetch-depth: 0 # o histórico inteiro, não só o último commit
- run: |
    docker run --rm -v "$PWD:/repo" "$TRUFFLEHOG_IMAGE" \
      git file:///repo --results=verified,unknown --fail --no-update
```

O TruffleHog tenta **verificar** cada credencial que encontra (faz uma chamada de leitura na API do provedor). `verified` é uma chave que funciona; `unknown` é uma que ele não conseguiu testar. As duas bloqueiam. Achou uma chave verdadeira? Apagar o commit não basta: **revogue a chave** primeiro, porque ela já foi exposta.

## SAST com Semgrep

<u>**SAST**</u> (Static Application Security Testing) lê o código sem executá-lo e procura padrões perigosos: SQL montado com concatenação, `eval` com entrada do usuário, credencial no código. Ele vê o código inteiro, mas não vê o que só acontece em execução.

O <u>**Semgrep**</u> escreve as regras no formato do próprio código, o que deixa fácil criar regras da casa.

### Exemplo: a regra que nunca funcionou

O repositório tinha uma regra própria de credencial desde o começo:

```yaml
- pattern: $VAR = "...password..."
```

No Semgrep, `"..."` casa com **qualquer** string, mas `"...password..."` **não** procura a palavra dentro dela. A regra não pegava nada, e a esteira passava verde. Isso só apareceu quando uma senha foi plantada de propósito numa cópia do repositório e ninguém reclamou.

A versão corrigida, em `configs/semgrep.yml`, olha o **nome** da variável:

```yaml
- id: hardcoded-credentials
  patterns:
    - pattern: $VAR = "$VALUE"
    - metavariable-regex:
        metavariable: $VAR
        regex: (?i).*(password|passwd|secret|api_?key|token|credential).*
    - metavariable-regex:
        metavariable: $VALUE
        regex: .{6,}
```

### Exemplo: teste da própria regra

Para não quebrar de novo em silêncio, `configs/semgrep.py` tem casos marcados que o Semgrep confere com `semgrep --test configs/`:

```python
# ruleid: hardcoded-credentials
db_password = "SuperSecret123password"

# ok: hardcoded-credentials
password = os.environ["DB_PASSWORD"]
```

`ruleid` tem que ser acusado; `ok` não pode ser. Se a regra mudar e parar de pegar a senha, o teste falha e a esteira para.

## SCA e configuração com Trivy

<u>**SCA**</u> (Software Composition Analysis) olha as **dependências**: a biblioteca que você instalou tem CVE conhecido? Hoje a maior parte do código de uma aplicação é de terceiros, então é aqui que aparece a maioria das vulnerabilidades.

O <u>**Trivy**</u> faz SCA e mais duas coisas no mesmo comando: procura **misconfigurations** em Dockerfile e manifestos do Kubernetes e procura segredos.

### Exemplo: só bloqueia o que tem correção

Arquivo `configs/trivy.yaml`:

```yaml
severity: [HIGH, CRITICAL]
exit-code: 1
vulnerability:
  ignore-unfixed: true
```

`ignore-unfixed` evita bloquear por um CVE que ainda não tem versão corrigida: não haveria o que atualizar. Ele continua aparecendo no relatório completo. Na validação deste repo, trocar `flask==3.1.3` por `flask==2.2.0` fez o Trivy parar a esteira com o CVE-2023-30861.

## Policy as code com OPA

<u>**Policy as code**</u> é escrever as regras da empresa ("container não roda como root", "todo Deployment tem limite de memória") como código versionado e testado, em vez de um PDF de boas práticas. O <u>**Conftest**</u> roda políticas escritas em **Rego**, a linguagem do Open Policy Agent (OPA), contra arquivos de configuração.

### Exemplo: namespaces separados

Os dois arquivos de política usavam `package main`. O Conftest junta tudo o que está no mesmo pacote, então a regra "o Dockerfile precisa de USER" era aplicada também ao YAML do Kubernetes. Agora cada arquivo tem seu pacote e a esteira escolhe qual usar:

```bash
conftest test Dockerfile -p policies -n docker
conftest test k8s/      -p policies -n kubernetes
```

Arquivo `policies/kubernetes.rego` (trecho):

```rego
deny contains msg if {
	container := input_containers[_]
	not container.securityContext.allowPrivilegeEscalation == false
	msg := sprintf("Container '%s': set securityContext.allowPrivilegeEscalation: false", [container.name])
}
```

E as políticas também têm testes (`policies/*_test.rego`), rodados com `conftest verify`. São 8 casos, 4 para cada política. No Kubernetes, por exemplo, um Deployment bom passa e um privilegiado, um sem limite e um com `latest` falham.

## Container endurecido

O Dockerfile deste repo aplica quatro regras:

| Regra | Linha | Por quê |
|---|---|---|
| Base fixada por digest | `FROM python:3.13-slim@sha256:ae14…` | Uma tag pode passar a apontar para outra imagem. O digest é o conteúdo |
| Usuário sem privilégio | `USER 10001` | Se o app for invadido, o atacante não é root no container |
| Healthcheck | `HEALTHCHECK … /health` | O orquestrador sabe quando reiniciar |
| Sem pip em execução | `pip uninstall -y pip setuptools wheel` | O container nunca instala nada, e as bibliotecas embutidas no pip eram os únicos CVEs HIGH da imagem |

O último item veio do próprio Trivy: a primeira imagem tinha 5 achados HIGH, todos em `urllib3` e `msgpack` **dentro do pip**, não no app. Remover o pip zerou a lista.

### Exemplo: o Deployment

Arquivo `k8s/deployment.yaml` (trecho):

```yaml
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities:
    drop: ["ALL"]
volumeMounts:
  - name: tmp
    mountPath: /tmp # gunicorn precisa de um diretório temporário gravável
```

Com o sistema de arquivos **somente leitura**, um invasor não consegue gravar um binário no container. O `/tmp` é a única exceção, num volume `emptyDir`.

## DAST com OWASP ZAP

<u>**DAST**</u> (Dynamic Application Security Testing) testa a aplicação **rodando**, de fora, como um atacante faria. Ele não vê o código, mas vê o que o SAST não vê: cabeçalhos HTTP, cookies, mensagens de erro, o comportamento real do servidor.

O **baseline** do <u>**OWASP ZAP**</u> navega pelo app e faz verificações passivas, sem ataque destrutivo. Cabe num pull request.

### Exemplo: o que bloqueia

Arquivo `configs/zap-baseline.conf`. Cada linha é `id`, ação e nome, separados por tab:

```
10021	FAIL	(X-Content-Type-Options Header Missing)
10038	FAIL	(Content Security Policy (CSP) Header Not Set)
40012	FAIL	(Cross Site Scripting (Reflected))
10049	INFO	(Non-Storable Content: the API sends Cache-Control: no-store on purpose)
```

O arquivo original tinha só duas colunas, e o ZAP se recusava a carregá-lo. Era mais uma etapa que nunca tinha rodado. Na primeira execução real, o ZAP apontou que o CSP não tinha `form-action`. O app passou a enviar `form-action 'none'; base-uri 'none'`, e o resultado ficou em 67 verificações aprovadas e nenhum aviso.

## SBOM e assinatura

Um <u>**SBOM**</u> (Software Bill of Materials) é a lista de tudo o que está dentro da imagem: pacotes do sistema, bibliotecas, versões. Quando sai um CVE novo, você procura no SBOM em vez de abrir imagem por imagem. O Syft gera o SBOM no formato CycloneDX.

A <u>**assinatura**</u> prova que a imagem saiu desta esteira e não foi trocada no caminho. O **cosign** faz isso no modo <u>**keyless**</u>: em vez de uma chave privada guardada num secret, ele usa o token OIDC que o GitHub dá ao job. O Sigstore emite um certificado de poucos minutos para aquela identidade e registra a assinatura num log público.

### Exemplo: assinar o digest, verificar a identidade

```bash
cosign sign --yes "ghcr.io/…@sha256:…"
cosign attest --yes --type cyclonedx --predicate sbom.cyclonedx.json "ghcr.io/…@sha256:…"
```

A verificação não aceita qualquer identidade do GitHub. A versão antiga usava `--certificate-identity-regexp=".*"`, que aceitaria a assinatura de **qualquer** workflow de **qualquer** repositório. A nova exige exatamente este:

```bash
ID="https://github.com/<owner>/<repo>/.github/workflows/devsecops.yml@refs/heads/main"
cosign verify --certificate-identity "$ID" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com "$IMAGE@sha256:…"
```

## Fixar versões

A esteira de segurança também é código de terceiros rodando com acesso ao seu repositório. Uma action referenciada por `@main` ou `@v1` roda o que o mantenedor (ou quem invadir a conta dele) publicar amanhã. Por isso:

- **Actions fixadas por SHA**, com a versão num comentário: `actions/checkout@3d3c42e5… # v7.0.1`.
- **Ferramentas por imagem com versão exata**: `aquasec/trivy:0.76.1`, não `latest`.
- **Permissões mínimas**: o workflow começa com `contents: read`; só o job de publicação ganha `packages: write` e `id-token: write`.

O Semgrep, ao varrer o workflow antigo, achou um `curl … | sh` para instalar o Trivy: baixar e executar um script direto da Internet, sem conferir nada. O workflow novo não tem nenhum.

## Resumo

Uma esteira **DevSecOps** coloca um **portão** em cada fase: segredos no **histórico** do Git, **SAST** no código, **SCA** nas dependências, **policy as code** no Dockerfile e no Kubernetes, varredura da imagem, **DAST** na aplicação rodando, **SBOM** e **assinatura** na publicação. Cada portão tem regra clara de bloqueio, e os cinco primeiros rodam em paralelo antes do build.

A lição principal deste repositório: **ferramenta que nunca falha não prova nada**. Duas regras do Semgrep e o arquivo do ZAP estavam quebrados desde o início, e a esteira parecia segura. Só um teste negativo (plantar problemas numa cópia e ver se a esteira para) revelou isso. Por isso as regras e as políticas agora têm seus próprios testes.

Na cadeia de suprimentos, a imagem é construída uma vez e as mesmas bytes são testadas e publicadas. O cosign assina o **digest** sem chave guardada, e a verificação aceita só a identidade deste workflow. Tudo o que roda na esteira tem versão fixa.

## Quiz

Um desenvolvedor commitou uma chave da AWS, percebeu e apagou o arquivo no commit seguinte. O TruffleHog ainda acusa. Por quê, e o que fazer primeiro?

- A chave continua no histórico do Git. Primeiro revogue a chave na AWS, porque ela já foi exposta; depois limpe o histórico se for necessário.

Seu time quer saber se alguma biblioteca da imagem tem a vulnerabilidade divulgada hoje de manhã, sem rodar um scan em cada imagem. O que deveria existir?

- Um SBOM por imagem. Basta procurar o pacote e a versão nos SBOMs já gerados.

O SAST passou limpo, mas o app responde sem o cabeçalho `X-Content-Type-Options`. Qual etapa deveria pegar isso?

- O DAST. Cabeçalho HTTP só existe com o app rodando; o SAST lê o código e não vê a resposta.

Uma regra própria do Semgrep nunca acusou nada em seis meses. Isso prova que o código está limpo?

- Não. Pode ser a regra que não casa com nada. Teste a regra com casos `ruleid` e `ok` (`semgrep --test`) e faça um teste negativo plantando o problema.

Por que a esteira usa `actions/checkout@3d3c42e5…` em vez de `actions/checkout@v7`?

- Uma tag pode ser movida para outro commit. O SHA é imutável, então ninguém troca o código que roda com acesso ao repositório.

A verificação do cosign usava `--certificate-identity-regexp=".*"`. Qual o risco?

- Qualquer workflow de qualquer repositório no GitHub conseguiria uma assinatura válida. A verificação tem que exigir a identidade exata deste workflow no `main`.

A imagem tinha 5 CVEs HIGH, todos em bibliotecas dentro do pip. Qual a correção mais limpa?

- Remover o pip da imagem final depois de instalar as dependências: o container não precisa instalar nada em execução.

O Conftest acusou "No USER instruction found" ao testar um Deployment do Kubernetes. O que está errado?

- As políticas de Dockerfile e de Kubernetes estão no mesmo pacote Rego. Separe em pacotes (`docker`, `kubernetes`) e use `--namespace` para cada tipo de arquivo.

## Recursos adicionais

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [Semgrep: testando regras](https://semgrep.dev/docs/writing-rules/testing-rules)
- [Open Policy Agent: testando políticas](https://www.openpolicyagent.org/docs/policy-testing)
- [Trivy](https://trivy.dev/)
- [OWASP ZAP](https://www.zaproxy.org/)
- [OWASP Docker Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html)
- [Sigstore](https://docs.sigstore.dev/)
- [SLSA: níveis de segurança da cadeia de suprimentos](https://slsa.dev/)
- [GitHub Actions: guia de hardening](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions)
