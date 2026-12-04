# mcpwall

O mcpwall executa um servidor MCP via stdio e encaminha mensagens JSON-RPC.
O proxy correlaciona respostas com suas requisições e encaminha cancelamentos
nos dois sentidos, incluindo sessões legadas com sampling e elicitação.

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

Esta etapa cobre o transporte stdio. O servidor é executado com as permissões
do usuário. Consulte o [README em inglês](README.md#known-limitations) para ver
as limitações.
