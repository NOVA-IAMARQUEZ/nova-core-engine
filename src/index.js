
const APP_ORIGIN = "https://nova-iamarquez.github.io";
const MODEL = "@cf/zai-org/glm-4.7-flash";

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin");

    const headers = {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": APP_ORIGIN,
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
      "Vary": "Origin"
    };

    const json = (data, status = 200) =>
      new Response(JSON.stringify(data), { status, headers });

    if (request.method === "OPTIONS") {
      return new Response(null, { headers });
    }

    if (origin && origin !== APP_ORIGIN) {
      return json({ error: "Origen no autorizado" }, 403);
    }

    const url = new URL(request.url);

    if (
      request.method === "GET" &&
      (url.pathname === "/" || url.pathname === "/health")
    ) {
      return json({
        name: "NOVA CORE",
        version: "0.3.0",
        status: "online",
        ai_binding_configured: Boolean(env.AI),
        model: MODEL,
        message: "NOVA CORE preparado para ejecutar inteligencia artificial."
      });
    }

    if (
      request.method === "POST" &&
      url.pathname === "/api/message"
    ) {
      if (!env.AI) {
        return json({
          success: false,
          ai_connected: false,
          error: "El servicio Workers AI no está disponible."
        }, 503);
      }

      try {
        const body = await request.json();

        if (
          typeof body.message !== "string" ||
          !body.message.trim()
        ) {
          return json({ error: "Mensaje vacío o inválido." }, 400);
        }

        const message = body.message.trim();

        if (message.length > 6000) {
          return json({
            error: "El mensaje supera el límite de 6000 caracteres."
          }, 400);
        }

        const result = await env.AI.run(MODEL, {
          messages: [
            {
              role: "system",
              content: `Eres NOVA, un asistente de inteligencia artificial
para investigación, razonamiento, planificación y desarrollo de software.

Tu función es ayudar a construir NOVA AI de forma progresiva.
Responde en español, con claridad y precisión.
Explica tus razonamientos y reconoce cuando no sabes algo.
No inventes resultados, pruebas ni capacidades.
Propón soluciones verificables y divide los proyectos complejos
en pasos pequeños.
Prioriza herramientas gratuitas y protege los datos del usuario.
Nunca afirmes que has ejecutado acciones que no has realizado.
Los cambios importantes requieren aprobación humana.`
            },
            {
              role: "user",
              content: message
            }
          ],
          max_tokens: 1000,
          temperature: 0.6
        });

        const answer =
          typeof result === "string"
            ? result
            : result.response || result.output || "";

        if (!answer) {
          throw new Error("El modelo no devolvió una respuesta de texto.");
        }

        return json({
          success: true,
          ai_connected: true,
          model: MODEL,
          reply: answer
        });

     } catch (error) {
        console.error("NOVA CORE AI ERROR:", error);
        console.error("NOVA CORE AI ERROR MESSAGE:", error?.message);
        console.error("NOVA CORE AI ERROR STACK:", error?.stack);

        return json({
          success: false,
          ai_connected: false,
          error: "No se pudo completar la consulta de inteligencia artificial.",
          detail: error?.message || "Error desconocido"
        }, 502);
      }
    }

    return json({ error: "Ruta no encontrada." }, 404);
  }
};
