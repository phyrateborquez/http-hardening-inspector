# Patrones de diseño

## Evaluador de cabecera (Strategy + tabla de reglas)

Cada cabecera tiene un evaluador puro con la misma firma:

```go
type Evaluator interface {
    ID() string
    Evaluate(values []string) domain.Finding
}
```

El registro de evaluadores es un slice fijo, no un mapa dinámico: el orden de presentación
es parte del contrato de la API y debe ser determinista.

## Puertos y adaptadores

`app` declara las interfaces que necesita (`HeaderFetcher`). `safefetch` las implementa.
Ningún paquete de adaptadores importa a otro; solo comparten `domain` y los puertos de `app`.

## Reglas como datos

Los pesos, umbrales de grado y recomendaciones viven en tablas constantes dentro de
`domain/scoring` y `domain/remediation`. La lógica recorre la tabla; no hay `if` dispersos.

## Resultado explícito (sin excepciones)

El dominio devuelve `Finding` con `Score`, `Max` e `Issues`. No hay pánicos ni errores
parciales: una cabecera ausente es un hallazgo con puntuación 0, no un fallo del proceso.

## Errores de borde

Los errores se clasifican solo en el adaptador de entrada, que es el que conoce HTTP:
`invalid_url`, `blocked_target`, `rate_limited`, `upstream_error`, `timeout`.

## Composition root

`cmd/inspector/main.go` es el único lugar donde se construyen las implementaciones
concretas y se inyectan en `app`. Nada más instancia adaptadores.
