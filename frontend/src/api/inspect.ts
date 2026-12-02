import type { ApiError, ErrorCode, Report } from '../types/report';

export class InspectError extends Error {
  readonly code: ErrorCode;
  readonly status: number;

  constructor(code: ErrorCode, status: number) {
    super(code);
    this.name = 'InspectError';
    this.code = code;
    this.status = status;
  }
}

const FALLBACK_CODE: ErrorCode = 'internal_error';

export function messageFor(code: ErrorCode): string {
  switch (code) {
    case 'invalid_url':
      return 'La URL no es valida. Usa una direccion completa que empiece por http:// o https://.';
    case 'blocked_target':
      return 'Ese destino no esta permitido: apunta a una red interna o local.';
    case 'rate_limited':
      return 'Demasiadas peticiones. Espera un minuto e intentalo de nuevo.';
    case 'upstream_error':
      return 'El sitio auditado no respondio correctamente.';
    case 'timeout':
      return 'El sitio tardo demasiado en responder (limite de 5 segundos).';
    case 'invalid_request':
      return 'La peticion no tiene el formato esperado.';
    case 'unsupported_media_type':
      return 'Tipo de contenido no soportado por la API.';
    case 'payload_too_large':
      return 'La peticion es demasiado grande.';
    case 'method_not_allowed':
      return 'Metodo HTTP no permitido.';
    case 'internal_error':
      return 'Error interno del servicio. Intentalo mas tarde.';
  }
}

function isErrorCode(value: unknown): value is ErrorCode {
  return typeof value === 'string' && value in MESSAGES;
}

const MESSAGES: Record<ErrorCode, true> = {
  invalid_url: true,
  blocked_target: true,
  rate_limited: true,
  upstream_error: true,
  timeout: true,
  invalid_request: true,
  unsupported_media_type: true,
  payload_too_large: true,
  method_not_allowed: true,
  internal_error: true,
};

export async function inspect(url: string, signal?: AbortSignal): Promise<Report> {
  const response = await fetch('/api/inspect', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url }),
    ...(signal ? { signal } : {}),
  });

  if (!response.ok) {
    let code: ErrorCode = FALLBACK_CODE;
    try {
      const payload = (await response.json()) as ApiError;
      if (isErrorCode(payload.error)) {
        code = payload.error;
      }
    } catch {
      code = FALLBACK_CODE;
    }
    throw new InspectError(code, response.status);
  }

  return (await response.json()) as Report;
}
