/**
 * MonitorHub Durable Object for authenticated WebSocket fan-out
 * using ephemeral single-use tickets sent in the first frame (never query strings).
 */
interface TicketRecord {
  userId: string;
  expiresAt: number;
}

export class MonitorHub implements DurableObject {
  private readonly tickets = new Map<string, TicketRecord>();
  private readonly sockets = new Map<WebSocket, { userId: string | null }>();

  constructor(private readonly state: DurableObjectState) {}

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    // Reject any credentials in query strings
    if (url.searchParams.has("token") || url.searchParams.has("ticket") || url.searchParams.has("auth")) {
      return Response.json({ error: "Credentials in query strings are forbidden" }, { status: 400 });
    }

    if (request.method === "POST" && url.pathname === "/ticket") {
      const body = (await request.json()) as { user_id: string };
      if (!body?.user_id) {
        return Response.json({ error: "Missing user_id" }, { status: 400 });
      }
      const ticketBytes = new Uint8Array(24);
      crypto.getRandomValues(ticketBytes);
      const ticket = Array.from(ticketBytes, (b) => b.toString(16).padStart(2, "0")).join("");
      this.tickets.set(ticket, { userId: body.user_id, expiresAt: Date.now() + 30_000 });
      return Response.json({ ticket, expires_in_seconds: 30 });
    }

    if (request.method === "POST" && url.pathname === "/broadcast") {
      const body = (await request.json()) as { user_id: string; event: unknown };
      const payload = JSON.stringify(body.event);
      let delivered = 0;
      for (const [ws, meta] of this.sockets.entries()) {
        if (meta.userId === body.user_id) {
          try {
            ws.send(payload);
            delivered++;
          } catch {
            this.sockets.delete(ws);
          }
        }
      }
      return Response.json({ delivered });
    }

    if (request.headers.get("Upgrade") === "websocket") {
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      server.accept();
      this.sockets.set(server, { userId: null });

      server.addEventListener("message", (evt) => {
        const meta = this.sockets.get(server);
        if (!meta) return;
        if (meta.userId !== null) return; // Already authenticated

        try {
          const msg = JSON.parse(String(evt.data)) as { type?: string; ticket?: string };
          if (msg?.type !== "auth" || !msg.ticket) {
            server.close(4001, "First frame must be auth ticket");
            this.sockets.delete(server);
            return;
          }
          const rec = this.tickets.get(msg.ticket);
          this.tickets.delete(msg.ticket); // Single-use
          if (!rec || rec.expiresAt < Date.now()) {
            server.close(4001, "Invalid or expired ticket");
            this.sockets.delete(server);
            return;
          }
          meta.userId = rec.userId;
          server.send(JSON.stringify({ type: "auth_ok", user_id: rec.userId }));
        } catch {
          server.close(4001, "Malformed auth frame");
          this.sockets.delete(server);
        }
      });

      server.addEventListener("close", () => {
        this.sockets.delete(server);
      });

      return new Response(null, { status: 101, webSocket: client });
    }

    return new Response("Not found", { status: 404 });
  }
}
