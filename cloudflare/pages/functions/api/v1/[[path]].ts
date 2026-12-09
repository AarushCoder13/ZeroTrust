export interface PagesEnv {
  API: {
    fetch(request: Request): Promise<Response>;
  };
}

export async function onRequest(context: { request: Request; env: PagesEnv }): Promise<Response> {
  if (!context.env?.API) {
    return Response.json({ error: "API service binding unavailable" }, { status: 503 });
  }
  return context.env.API.fetch(context.request);
}
