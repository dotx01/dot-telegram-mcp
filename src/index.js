import OAuthProvider from "@cloudflare/workers-oauth-provider";

const OWNER_ID = "368166635";
const BASE_URL =
  "https://dot-telegram-mcp.cheer-icky-runner.workers.dev";

const escapeHTML = (value) =>
  String(value).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[c]);

async function telegram(env, method, params = {}) {
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) {
    throw new Error("Telegram secrets are missing");
  }

  const response = await fetch(
    `https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/${method}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(params)
    }
  );

  const data = await response.json();

  if (!response.ok || !data.ok) {
    throw new Error(data.description || "Telegram API error");
  }

  return data.result;
}

const toolList = [
  {
    name: "bridge_status",
    description: "Check the secure Dot Telegram connection",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false
    },
    annotations: {
      readOnlyHint: true
    }
  },
  {
    name: "telegram_bot_info",
    description: "Get information about the Telegram bot",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false
    },
    annotations: {
      readOnlyHint: true
    }
  },
  {
    name: "telegram_group_info",
    description: "Get information about the configured Telegram group",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false
    },
    annotations: {
      readOnlyHint: true
    }
  },
  {
    name: "telegram_send_message",
    description: "Send a message to the authorized Telegram group",
    inputSchema: {
      type: "object",
      properties: {
        text: {
          type: "string",
          minLength: 1,
          maxLength: 4096
        }
      },
      required: ["text"],
      additionalProperties: false
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true
    }
  }
];

const mcpHandler = {
  async fetch(request, env, ctx) {
    if (String(ctx.props?.userId) !== OWNER_ID) {
      return new Response("Forbidden", { status: 403 });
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

    const reply = (result) =>
      Response.json({
        jsonrpc: "2.0",
        id: msg.id,
        result
      });

    if (msg.method === "initialize") {
      return reply({
        protocolVersion: "2025-03-26",
        capabilities: { tools: {} },
        serverInfo: {
          name: "dot-telegram-mcp",
          version: "3.0.0"
        }
      });
    }

    if (msg.method === "ping") return reply({});

    if (msg.method === "tools/list") {
      return reply({ tools: toolList });
    }

    if (msg.method === "tools/call") {
      try {
        let result;

        switch (msg.params?.name) {
          case "bridge_status":
            result = {
              status: "online",
              authenticated: true,
              telegramConfigured: Boolean(
                env.TELEGRAM_BOT_TOKEN &&
                env.TELEGRAM_CHAT_ID
              )
            };
            break;

          case "telegram_bot_info":
            result = await telegram(env, "getMe");
            break;

          case "telegram_group_info": {
            const chat = await telegram(env, "getChat", {
              chat_id: env.TELEGRAM_CHAT_ID
            });

            result = {
              id: chat.id,
              title: chat.title,
              type: chat.type
            };
            break;
          }

          case "telegram_send_message": {
            const text = msg.params?.arguments?.text;

            if (
              typeof text !== "string" ||
              !text.trim() ||
              text.length > 4096
            ) {
              throw new Error("Invalid message");
            }

            const sent = await telegram(env, "sendMessage", {
              chat_id: env.TELEGRAM_CHAT_ID,
              text
            });

            result = {
              sent: true,
              message_id: sent.message_id
            };
            break;
          }

          default:
            throw new Error("Unknown tool");
        }

        return reply({
          content: [{
            type: "text",
            text: JSON.stringify(result)
          }]
        });

      } catch {
        return reply({
          isError: true,
          content: [{
            type: "text",
            text: "Tool failed. Check configuration and permissions."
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

const authHandler = {
  async fetch(request, env) {
    const url = new URL(request.url);
    const oauth = env.OAUTH_PROVIDER;

    try {
      if (url.pathname === "/authorize") {
        if (request.method === "GET") {
          const info = await oauth.parseAuthRequest(request);
          const client = await oauth.lookupClient(info.clientId);
          const consent = await oauth.beginConsent(info);

          consent.headers.set(
            "Content-Type", "text/html; charset=utf-8"
          );

          return new Response(`
            <!DOCTYPE html>
            <html>
            <head>
              <meta name="viewport"
                    content="width=device-width,initial-scale=1">
              <title>Dot Telegram Bridge</title>
            </head>
            <body style="font-family:system-ui;max-width:480px;
                         margin:60px auto;padding:24px">
              <h1>Dot Telegram Bridge</h1>
              <p>Application:
                ${escapeHTML(client?.clientName || info.clientId)}
              </p>
              <p>This application can inspect your configured
                 Telegram group and send messages to it.</p>
              <form method="POST" action="/authorize">
                <input type="hidden" name="handle"
                       value="${escapeHTML(consent.handle)}">
                <button name="decision" value="approve">
                  Authorize with GitHub
                </button>
                <button name="decision" value="deny">
                  Cancel
                </button>
              </form>
            </body>
            </html>
          `, { headers: consent.headers });
        }

        if (request.method === "POST") {
          const form = await request.formData();
          const handle = String(form.get("handle"));

          if (form.get("decision") !== "approve") {
            const denied = await oauth.denyConsent(request, handle);
            return new Response(null, {
              status: 302,
              headers: denied.headers
            });
          }

          const approved = await oauth.approveConsent(
            request, handle
          );

          const upstream = await oauth.beginUpstream(
            approved.request,
            { headers: approved.headers }
          );

          const github = new URL(
            "https://github.com/login/oauth/authorize"
          );

          github.searchParams.set(
            "client_id", env.GITHUB_CLIENT_ID
          );

          github.searchParams.set(
            "redirect_uri", BASE_URL + "/callback"
          );

          github.searchParams.set("state", upstream.state);
          github.searchParams.set("scope", "read:user");

          upstream.headers.set("Location", github.toString());

          return new Response(null, {
            status: 302,
            headers: upstream.headers
          });
        }
      }

      if (url.pathname === "/callback" &&
          request.method === "GET") {

        const upstream = await oauth.finishUpstream(request);
        const code = url.searchParams.get("code");

        if (!code) {
          return new Response("Authorization cancelled", {
            status: 400,
            headers: upstream.headers
          });
        }

        const tokenResponse = await fetch(
          "https://github.com/login/oauth/access_token",
          {
            method: "POST",
            headers: {
              "Accept": "application/json",
              "Content-Type": "application/json"
            },
            body: JSON.stringify({
              client_id: env.GITHUB_CLIENT_ID,
              client_secret: env.GITHUB_CLIENT_SECRET,
              code,
              redirect_uri: BASE_URL + "/callback"
            })
          }
        );

        const tokens = await tokenResponse.json();

        if (!tokens.access_token) {
          return new Response("GitHub authorization failed", {
            status: 401
          });
        }

        const userResponse = await fetch(
          "https://api.github.com/user",
          {
            headers: {
              Authorization: `Bearer ${tokens.access_token}`,
              "User-Agent": "Dot-Telegram-MCP",
              Accept: "application/vnd.github+json"
            }
          }
        );

        const user = await userResponse.json();

        if (
          !userResponse.ok ||
          String(user.id) !== OWNER_ID
        ) {
          return new Response("Access denied", {
            status: 403
          });
        }

        const authorization =
          await oauth.completeAuthorization({
            request: upstream.request,
            userId: OWNER_ID,
            metadata: { login: user.login },
            scope: upstream.request.scope,
            props: { userId: OWNER_ID }
          });

        upstream.headers.set(
          "Location", authorization.redirectTo
        );

        return new Response(null, {
          status: 302,
          headers: upstream.headers
        });
      }

      if (url.pathname === "/") {
        return Response.json({
          status: "online",
          service: "Dot Telegram Bridge",
          version: "3.0.0",
          authentication: "OAuth",
          mcp: "/mcp"
        });
      }

      return new Response("Not found", { status: 404 });

    } catch {
      return new Response(
        "Authorization failed. Please reconnect.",
        { status: 400 }
      );
    }
  }
};

export default new OAuthProvider({
  apiRoute: "/mcp",
  apiHandler: mcpHandler,
  defaultHandler: authHandler,
  authorizeEndpoint: "/authorize",
  tokenEndpoint: "/token",
  clientRegistrationEndpoint: "/register",
  scopesSupported: ["mcp:read", "mcp:write"],
  resourceMetadata: {
    resource: BASE_URL + "/mcp",
    authorization_servers: [BASE_URL]
  }
});
