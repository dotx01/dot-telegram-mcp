export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (url.pathname !== "/mcp") {
      return Response.json({
        status: "online",
        service: "Dot Telegram Bridge",
        mcp: "/mcp",
        version: "2.0.0"
      });
    }

    if (request.method !== "POST") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "POST" }
      });
    }

    let msg;
    try {
      msg = await request.json();
    } catch {
      return Response.json({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error" }
      });
    }

    if (msg.id === undefined) {
      return new Response(null, { status: 202 });
    }

    const reply = (result) => Response.json({
      jsonrpc: "2.0",
      id: msg.id,
      result
    });

    switch (msg.method) {
      case "initialize":
        return reply({
          protocolVersion: "2025-03-26",
          capabilities: { tools: {} },
          serverInfo: {
            name: "dot-telegram-mcp",
            version: "2.0.0"
          }
        });

      case "ping":
        return reply({});

      case "tools/list":
        return reply({
          tools: [{
            name: "bridge_status",
            description: "Check Dot Telegram Bridge connection",
            inputSchema: {
              type: "object",
              properties: {}
            },
            annotations: {
              readOnlyHint: true,
              openWorldHint: false
            }
          }]
        });

      case "tools/call":
        if (msg.params?.name === "bridge_status") {
          return reply({
            content: [{
              type: "text",
              text: "Dot Telegram MCP is connected successfully!"
            }]
          });
        }
    }

    return Response.json({
      jsonrpc: "2.0",
      id: msg.id,
      error: {
        code: -32601,
        message: "Method not found"
      }
    });
  }
};
