export default {
  async fetch(request) {
    const url = new URL(request.url);

    const headers = {
      "Content-Type": "application/json; charset=utf-8"
    };

    if (request.method === "GET" &&
        (url.pathname === "/" || url.pathname === "/health")) {
      return new Response(JSON.stringify({
        name: "NOVA CORE",
        version: "0.1.0",
        status: "online",
        ai_connected: false,
        message: "Motor central iniciado. IA externa pendiente de conexión."
      }), { headers });
    }

    if (request.method === "POST" &&
        url.pathname === "/api/message") {
      try {
        const data = await request.json();

        if (typeof data.message !== "string" ||
            !data.message.trim()) {
          return new Response(JSON.stringify({
            error: "Debes enviar un mensaje."
          }), { status: 400, headers });
        }

        return new Response(JSON.stringify({
          name: "NOVA CORE",
          received: true,
          message: data.message,
          ai_connected: false,
          response: "Mensaje recibido. El modelo de IA todavía no está conectado."
        }), { headers });
      } catch {
        return new Response(JSON.stringify({
          error: "Solicitud JSON no válida."
        }), { status: 400, headers });
      }
    }

    return new Response(JSON.stringify({
      error: "Ruta no encontrada."
    }), { status: 404, headers });
  }
};
