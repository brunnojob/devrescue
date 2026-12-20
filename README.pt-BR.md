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
node bin/devrescue.js doctor .
```

## Publicação

O workflow **GitHub Pages** publica o frontend. A API precisa de um App Service existente, das configurações privadas no Azure e da autorização OIDC para o workflow **Azure API**. Defina `DEVRESCUE_API_URL` nas variáveis do repositório para conectar a interface. Veja os passos exatos em [docs/AZURE.md](docs/AZURE.md).

A configuração do banco e os schemas foram preservados. Nenhuma migração remota é executada pelo deploy. A conectividade real deve ser verificada no runtime; um build verde não comprova conexão. Sem a URL da API, o acesso às contas informa que a configuração está pendente.

GitHub Pages hospeda arquivos estáticos. Pro e Developer Program não transformam o Pages em servidor Node nem garantem créditos Azure. Nenhum recurso pago é criado automaticamente.

O acesso hospedado mantém o teste de três horas por identidade GitHub e acesso de patrocinadores. O código e o CLI local continuam MIT. A remoção de segredos é baseada em padrões: revise os relatórios antes de compartilhar.

## Limites e privacidade

A CLI raiz e a Action usam 20 regras. O navegador e a CLI de `apps/web` usam 21. Logs UTF-8 aceitam até 2 MiB, 60 mil linhas, 16.384 unidades UTF-16 por linha e 200 grupos. A raiz rejeita texto acima dos limites e para ao chegar a 200 grupos. O web indica cortes nas linhas ou nos grupos. A saída é 0 para sucesso, 1 para achados com `--fail-on-findings` e 2 para erro de entrada, uso ou operação.

Use `analyze -` para stdin, `compare antes.log depois.log` para comparar, `doctor . --json` para verificar e `fix .` para visualizar. Apenas `fix . --apply ignore-env` altera o projeto. Trabalhe em diretórios confiáveis e estáveis. Sem rede na CLI, a análise escreve no terminal e, se configurado, em `GITHUB_STEP_SUMMARY`. O JSON raiz mantém `sanitizedLog` vazio. A exportação web usa IDs por regra e ordem, referências de linha e `generatedAt: null`. Nomes e caminhos podem expor dados sensíveis. A triagem não substitui a auditoria, o SAST ou os testes do projeto.

Use os logs originais na comparação. O agrupamento e a comparação distinguem os caminhos em memória, mesmo quando o relatório mostra `[path omitted]`. A identidade privada não fica no JSON.

As prévias de `doctor` e `fix` usam `version: 1`, `operation: "append"` e `delta` no lugar de `before` e `after`. O campo `delta` contém apenas o acréscimo. Nunca substitua o arquivo por esse conteúdo. O helper local `applyPatch` verifica a existência do arquivo, o SHA-256 original e o acréscimo exato permitido. Também aceita o formato antigo com os dois conteúdos integrais correspondentes. A CLI recalcula a proposta ao executar `fix . --apply ignore-env`.

A conta hospedada consulta a API. O envio de um resumo exige revisão e ação explícita. Histórico, idioma e tema duram apenas na memória da página. Limpar descarta entradas, resultados, histórico e checklist. Arquivos baixados, dados de versões anteriores e relatórios remotos exigem exclusão separada.

Não há confirmação de publicação no npm. Em um checkout revisado, rode `npm pack` e depois `npx --offline --yes --package ./brunnodev-devrescue-0.1.0.tgz devrescue --help`. Veja os [limites](docs/LIMITATIONS.md) e as [permissões mínimas](SECURITY.md).
