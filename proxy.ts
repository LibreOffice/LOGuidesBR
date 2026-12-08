// proxy.ts (raiz do projeto) — Next.js 16 ("proxy" é o novo nome do middleware)
//
// CSP com NONCE gerado a cada requisição. O Next lê o nonce deste cabeçalho
// e o aplica sozinho em todos os seus <script> — desde que a página seja
// renderizada de forma dinâmica (ver app/layout.tsx).
//
// Substitui a CSP com hashes 'sha256-...': os scripts inline do Next mudam a
// cada build e a cada página, então hashes fixos sempre quebram no deploy.

import { NextResponse, type NextRequest } from "next/server";

export function proxy(request: NextRequest) {
  const nonce = Buffer.from(crypto.randomUUID()).toString("base64");
  const dev = process.env.NODE_ENV !== "production";

  const csp = [
    "default-src 'self'",
    // 'strict-dynamic': scripts carregados pelos scripts com nonce também são aceitos
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${dev ? " 'unsafe-eval'" : ""}`,
    // Tailwind/React usam atributos style — exigem 'unsafe-inline' em style-src (risco baixo)
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self' data:",
    "connect-src 'self'",
    "frame-src 'self' blob:", // pré-visualização de PDF em iframe
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    ...(dev ? [] : ["upgrade-insecure-requests"]),
  ].join("; ");

  // O cabeçalho vai na REQUISIÇÃO (para o Next ler o nonce) e na RESPOSTA (para o navegador)
  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("x-nonce", nonce);
  requestHeaders.set("Content-Security-Policy", csp);

  const response = NextResponse.next({ request: { headers: requestHeaders } });
  response.headers.set("Content-Security-Policy", csp);
  return response;
}

export const config = {
  matcher: [
    {
      // tudo, menos rotas de API e arquivos estáticos (não precisam de nonce)
      source: "/((?!api|_next/static|_next/image|favicon.ico|branding/).*)",
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
};
