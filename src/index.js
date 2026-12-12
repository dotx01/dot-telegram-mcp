export default {
  async fetch(request, env, ctx) {
    return Response.json({
      status: "online",
      service: "Dot Telegram Bridge",
      version: "1.0.0",
      message: "Cloudflare Worker is running!"
    });
  }
};
