# mcpwall

O mcpwall aplica políticas às mensagens JSON-RPC entre clientes e servidores
MCP. Ele pode executar um servidor stdio ou fornecer um endpoint Streamable
HTTP conectado a um servidor stdio ou HTTP. O proxy correlaciona respostas
com suas requisições e encaminha cancelamentos. Sessões legadas também
permitem sampling e elicitação.

## Executar a partir do código-fonte

No repositório, use Node.js 22 ou superior, execute `npm ci` e depois
`npm run build`. Para testar com o servidor sintético do projeto, execute:

```sh
node dist/cli.js wrap -- node test/fixtures/sdk-server.mjs
```

Informe o executável do servidor e seus argumentos após `wrap --`. No Windows,
quando o servidor for distribuído como um script `.cmd`, use o Node.js para
executar o arquivo JavaScript diretamente.

O proxy encaminha metadados da revisão
[2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28)
e a negociação da revisão
[2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25).
Os limites de tamanho de mensagens e duração da sessão são configurados por
`MCPWALL_MAX_FRAME_BYTES` e `MCPWALL_SESSION_TIMEOUT_MS`.

## Validar uma política

```sh
node dist/cli.js check docs/example-policy.yaml
```

Use `wrap --policy` para filtrar a lista de ferramentas, controlar chamadas
e aplicar limites por sessão. A política de respostas pode ocultar segredos,
sinalizar ou bloquear suspeitas de injeção de prompt e limitar o tamanho
dos resultados. Use `wrap --pins` para detectar alterações nas definições
das ferramentas. O servidor é executado com as permissões do usuário.
Consulte o [guia de políticas](docs/policy.md) para ver exemplos e limitações.

O [guia de aprovações e auditoria](docs/operations.md) explica como aprovar
chamadas e verificar os registros. O [guia de clientes](docs/clients.md) mostra
como visualizar, aplicar e desfazer mudanças na configuração.

## Servir por Streamable HTTP

Inicie um endpoint HTTP local com o servidor stdio sintético do repositório.

```sh
node dist/cli.js serve --port 0 --upstream node -- test/fixtures/sdk-server.mjs
```

Configure o cliente com a URL `/mcp` exibida na saída padrão. `--port 0`
seleciona uma porta disponível. Para conectar um servidor HTTP, passe a URL
do endpoint em `--upstream`. Consulte o [guia do transporte HTTP](docs/http.md).
