package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"http-hardening-inspector/backend/internal/adapters/in/httpapi"
	"http-hardening-inspector/backend/internal/adapters/out/safefetch"
	"http-hardening-inspector/backend/internal/app"
)

func main() {
	addr := flag.String("addr", ":8080", "direccion de escucha del servidor HTTP")
	staticDir := flag.String("static-dir", "", "carpeta con el frontend compilado (vacio: no se sirve frontend)")
	fetchTimeout := flag.Duration("fetch-timeout", 5*time.Second, "timeout total de la auditoria externa")
	ratePerMinute := flag.Int("rate-per-minute", 20, "peticiones permitidas por IP y minuto")
	rateBurst := flag.Int("rate-burst", 5, "rafaga inicial permitida por IP")
	shutdownTimeout := flag.Duration("shutdown-timeout", 10*time.Second, "tiempo para cerrar ordenadamente")
	flag.Parse()

	fetcher := safefetch.New(safefetch.Options{Timeout: *fetchTimeout})
	inspector := app.NewInspector(fetcher)
	limiter := httpapi.NewLimiter(*ratePerMinute, *rateBurst)

	root := http.NewServeMux()
	root.Handle("/api/", httpapi.NewHandlerWithLimiter(inspector, limiter))

	if *staticDir != "" {
		static, err := httpapi.NewStatic(*staticDir)
		if err != nil {
			log.Fatalf("no se pudo abrir la carpeta estatica %q: %v", *staticDir, err)
		}
		defer static.Close()
		root.Handle("/", static)
	} else {
		root.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		})
	}

	server := &http.Server{
		Addr:              *addr,
		Handler:           root,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	serveErr := make(chan error, 1)

	go func() {
		log.Printf("http-hardening-inspector escuchando en %s", *addr)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
		}
	}()

	select {
	case err := <-serveErr:
		log.Fatalf("servidor detenido: %v", err)
	case <-ctx.Done():
		log.Print("senal recibida, cerrando ordenadamente")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), *shutdownTimeout)
	defer cancel()

	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Printf("cierre incompleto: %v", err)
		os.Exit(1)
	}

	log.Print("servidor cerrado")
}
