# DevRescue

**Menos ruído nos logs. Evidência clara. Correções para revisar.**

[Ferramenta](https://brunnojob.github.io/devrescue/) · [English](README.md) · [Configurar Azure](docs/AZURE.md) · [Patrocinar](https://github.com/sponsors/brunnojob)

O DevRescue identifica falhas conhecidas em logs, agrupa ocorrências, mostra arquivo/linha quando disponíveis e sugere comandos e etapas de correção. Não executa sugestões nem promete resolver todo erro.

- Análise, diagnóstico com trecho de código informado pelo usuário, comparação, checklist e histórico local opcional.
- Exportação Markdown/JSON, oito temas e idiomas PT/EN.
- Frontend React/Vite diretamente no GitHub Pages, sem iframe ou gateway externo.
- API própria Node.js 22 no Azure: contas, sessões, CSRF, OAuth direto do GitHub com PKCE e verificação de Sponsors.
- PostgreSQL existente `rg-db-wallmarket.postgres.database.azure.com`, com TLS verificado e relatórios isolados por usuário. Logs completos ficam locais; o envio de um resumo revisado é explícito.
- CLI local e GitHub Action para diagnosticar logs; o CLI raiz também verifica a configuração do repositório.

## Executar

```sh
cd apps/web
npm ci
npm run dev
npm test
npm run build
```

O endereço local inclui `/devrescue/`. O CLI raiz usa Node 22 ou superior:

```sh
node bin/devrescue.js analyze examples/build.log --markdown
node bin/devrescue.js analyze examples/build.log --format sarif > findings.sarif
node bin/devrescue.js analyze examples/build.log --format junit > junit.xml
node bin/devrescue.js analyze examples/build.log --json --output reports/devrescue.json # arquivo UTF-8, sem redirecionamento do shell
node bin/devrescue.js doctor .
```

## GitLab CI e CircleCI

Exemplos sem token e sem instalação, que executam o mesmo CLI local sem dependências, estão em [examples/gitlab-ci.yml](examples/gitlab-ci.yml), [examples/circleci.yml](examples/circleci.yml), [examples/azure-pipelines.yml](examples/azure-pipelines.yml), [examples/bitbucket-pipelines.yml](examples/bitbucket-pipelines.yml) e [examples/Jenkinsfile](examples/Jenkinsfile). Copie um dos arquivos para a raiz do repositório com o nome esperado pela CI, capture seu log como indicado e revise o relatório Markdown sanitizado. Os comandos sugeridos são apenas exibidos para revisão e nunca são executados.
O CLI raiz gera o relatório SARIF 2.1.0 (`--format sarif`) ou JUnit XML (`--format junit`) localmente. Cada grupo inclui o número de ocorrências e a primeira linha do log. Alguns leitores ocultam resultados sem um caminho relativo e uma linha de código válidos. Revise os caminhos antes de compartilhar o arquivo.

## Publicação

O workflow **GitHub Pages** publica o frontend. A API precisa de um App Service existente, das configurações privadas no Azure e da autorização OIDC para o workflow **Azure API**. Defina `DEVRESCUE_API_URL` nas variáveis do repositório para conectar a interface. Veja os passos exatos em [docs/AZURE.md](docs/AZURE.md).

A configuração do banco e os schemas foram preservados. Nenhuma migração remota é executada pelo deploy. A conectividade real deve ser verificada no runtime; um build verde não comprova conexão. Sem a URL da API, o acesso às contas informa que a configuração está pendente.

GitHub Pages hospeda arquivos estáticos. Pro e Developer Program não transformam o Pages em servidor Node nem garantem créditos Azure. Nenhum recurso pago é criado automaticamente.

O acesso hospedado mantém o teste de três horas por identidade GitHub e acesso de patrocinadores. O código e o CLI local continuam MIT. A remoção de segredos é baseada em padrões: revise os relatórios antes de compartilhar.

## Limites e privacidade

Use `--summary-only` para exibir contagens e a categoria mais frequente em uma linha. Use `--exit-on-error` como alternativa a `--fail-on-findings`.

A CLI raiz e a Action usam 59 regras, incluindo falhas fatais do Node.js, tracebacks de Python, `IndentationError` e o erro de ambiente gerenciado externamente do pip, diagnósticos de compilação, testes com falha, condições de corrida e pilhas de chamadas de `panic` em Go, falhas do pytest, blocos de erro do Terraform, diagnósticos de Rust e Clippy, falhas do `cargo` e do linker, falhas de compilação em C# e testes .NET, erros de build do Vite, esbuild e webpack, falhas do Jest e Vitest, diagnósticos da JVM, erros de Helm e Kubernetes e falhas de build e Compose do Docker. O navegador e a CLI de `apps/web` usam 25. Logs UTF-8 aceitam até 2 MiB, 60 mil linhas, 16.384 unidades UTF-16 por linha e 200 grupos. A raiz rejeita texto acima dos limites e para ao chegar a 200 grupos. O web indica cortes nas linhas ou nos grupos. A saída é 0 para sucesso, 1 para achados com `--fail-on-findings` e 2 para erro de entrada, uso ou operação.

Use `analyze -`, `analyze --stdin` ou envie o log por um pipe direto para `devrescue`, `compare antes.log depois.log` para comparar, `doctor . --json` para verificar e `fix .` para visualizar. Apenas `fix . --apply ignore-env` altera o projeto. Trabalhe em diretórios confiáveis e estáveis. Sem rede na CLI, a análise escreve no terminal, ou em um arquivo novo indicado por `--output`, e, se configurado, em `GITHUB_STEP_SUMMARY`. O JSON raiz mantém `sanitizedLog` vazio. A exportação web usa IDs por regra e ordem, referências de linha e `generatedAt: null`. Nomes e caminhos podem expor dados sensíveis. A triagem não substitui a auditoria, o SAST ou os testes do projeto.

Use os logs originais na comparação. O agrupamento e a comparação distinguem os caminhos em memória, mesmo quando o relatório mostra `[path omitted]`. A identidade privada não fica no JSON.

Os scripts existentes podem continuar usando `doctor --json` e `fix`. Por padrão, ambos mantêm o JSON original com os conteúdos completos em `before` e `after`. Use `--json-version 1` para selecionar esse formato explicitamente. Mantenha essas prévias no ambiente local, pois o arquivo pode conter caminhos ou comentários privados.

Use `doctor . --json --json-version 2` ou `fix . --json-version 2` para obter um relatório com `schemaVersion: 2` e patches com `version: 2`, `operation: "append"`, `id`, `file`, `exists`, `beforeHash` e `delta`. Acrescente o delta ao arquivo validado. O helper local `applyPatch` valida os dois formatos, incluindo a existência do arquivo, o hash original e o acréscimo exato. `fix . --apply ignore-env` mantém o comportamento anterior de gravação e retorno.

A conta hospedada consulta a API. O envio de um resumo exige revisão e ação explícita. Histórico, idioma e tema duram apenas na memória da página. Limpar descarta entradas, resultados, histórico e checklist. Arquivos baixados, dados de versões anteriores e relatórios remotos exigem exclusão separada.

Não há confirmação de publicação no npm. Em um checkout revisado, rode `npm pack` e depois `npx --offline --yes --package ./brunnodev-devrescue-0.1.0.tgz devrescue --help`. Veja os [limites](docs/LIMITATIONS.md) e as [permissões mínimas](SECURITY.md).
