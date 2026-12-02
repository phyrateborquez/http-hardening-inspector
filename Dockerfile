FROM node:24-alpine AS frontend

WORKDIR /app

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ ./
RUN npm run build

FROM golang:1.26-alpine AS backend

WORKDIR /src

COPY backend/go.mod ./
RUN go mod download

COPY backend/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/inspector ./cmd/inspector

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=backend /out/inspector /inspector
COPY --from=frontend /app/dist /static

USER nonroot:nonroot

EXPOSE 8080

ENTRYPOINT ["/inspector"]
CMD ["-addr", ":8080", "-static-dir", "/static"]
