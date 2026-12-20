# Estado desta versão

## Implementado nesta revisão

- ALX1 (VIP Player via Playerflix) e ALX4 (WatchPlay manual) começam a ser verificados em paralelo.
- O vencedor é o primeiro cuja playlist devolve HTTP 2xx e contém `#EXTM3U` no início.
- Apenas o vencedor é guardado como fonte `working` em `catalog_sources`; os dois resultados são registados em `catalog_checks`.
- O mesmo fluxo paralelo é usado pelos caminhos de pesquisa, detalhes e `/api/play` que passam pelo resolvedor de catálogo.
- A descoberta TMDB percorre feeds de popularidade, lançamentos recentes e títulos antigos, com cursores por tipo e estratégia. Deixou de parar ao atingir 100 títulos ou na página 20.
- Painel privado em `/admin`, com pesquisa, detalhes, histórico de testes, métricas, jobs, pausa/retoma, sync manual e diagnóstico Groq.
- Diagnósticos Groq são guardados no `stream_cache` existente (últimos 30), sem criar tabelas.
- O módulo Supabase já não impede a importação local da aplicação quando as credenciais não estão presentes; operações que precisam do banco continuam protegidas.
- Corrigido o caminho da pasta de templates para que `player.html` e o painel sejam encontrados pelo Flask.

## Ainda pendente antes de produção

- O endpoint de sincronização ainda processa lotes dentro do pedido HTTP. A fila `catalog_jobs` aparece no painel, mas ainda não existe um worker dedicado a consumir jobs com retries e recuperação de jobs abandonados.
- O cron-job.org tem de ser configurado manualmente com o URL, header secreto e JSON descritos em `docs/CRON_JOB_ORG.md`.
- Não foram feitas alterações nem migrations no Supabase. A revisão usa as tabelas já existentes; os contadores do painel dependem de a Data API permitir leitura dessas tabelas com a chave de serviço do backend.
- Não foi feito deploy no Render nem teste contra as credenciais reais/TMDB/Groq. A validação feita aqui foi estática (compilação/AST e testes isolados do fluxo concorrente), não um teste end-to-end remoto.
- Antes de ativar o painel, configurar `ADMIN_USERNAME`, `ADMIN_PASSWORD` e `GROQ_API_KEY` no ambiente privado do Render. Não guardar esses valores no GitHub.

## Proteções preservadas

- Não foram alteradas as rotas `/api/stream/*` nem `/api/proxy*`.
- Não foi alterado `CACHE_TTL` nem a lógica de cache da reprodução.
- Não são guardadas URLs M3U8 temporárias como links permanentes do catálogo.
- A chave `SUPABASE_SERVICE_KEY`, `LIX_CRON_SECRET` e a chave Groq não são enviadas ao browser.
