const APP_ORIGIN = "https://nova-iamarquez.github.io";

export default {
  async fetch(request) {
    const origin = request.headers.get("Origin");

    const headers = {
      "Content-Type": "application/json",
      "Access-Control-Allow-Origin": APP_ORIGIN,
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
      "Vary": "Origin"
    };

    if (request.method === "OPTIONS") {
      return new Response(null, { headers });
    }

    if (origin && origin !== APP_ORIGIN) {
      return new Response(
        JSON.stringify({ error: "Origen no autorizado" }),
        { status: 403, headers }
      );
    }

    const url = new URL(request.url);

    if (request.method === "GET" &&
        (url.pathname === "/" || url.pathname === "/health")) {
      return new Response(JSON.stringify({
        name: "NOVA CORE",
        version: "0.2.0",
        status: "online",
        ai_connected: false,
        message: "Motor central preparado para recibir mensajes."
      }), { headers });
    }

    if (request.method === "POST" &&
        url.pathname === "/api/message") {
      try {
        const body = await request.json();

        if (typeof body.message !== "string" ||
            !body.message.trim()) {
          return new Response(
            JSON.stringify({ error: "Mensaje vacío o inválido" }),
            { status: 400, headers }
          );
        }

        return new Response(JSON.stringify({
          success: true,
          ai_connected: false,
          received: body.message,
          reply: "NOVA CORE recibió tu mensaje. El modelo de IA todavía está pendiente de conexión."
        }), { headers });

      } catch {
        return new Response(
          JSON.stringify({ error: "JSON inválido" }),
          { status: 400, headers }
        );
      }
    }

    return new Response(
      JSON.stringify({ error: "Ruta no encontrada" }),
      { status: 404, headers }
    );
  }
};
