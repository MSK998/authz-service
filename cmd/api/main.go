package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/MSK998/authz-service/internal/bootstrap"
	"github.com/MSK998/authz-service/internal/server"
	"github.com/MSK998/authz-service/internal/store"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:9876", "listen address")
	dbPath := flag.String("db", "./store.db", "path to the SQLite database")
	doBootstrap := flag.Bool("bootstrap", false, "create the root tenant and its first key on startup, if absent")
	flag.Parse()

	db, err := store.New(*dbPath)
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer db.Close()

	if err := db.Migrate(); err != nil {
		log.Fatalf("migrate: %v", err)
	}

	if *doBootstrap {
		key, err := bootstrap.CreateRoot(context.Background(), db)
		switch {
		case errors.Is(err, bootstrap.ErrRootExists):
			// Already initialised; stay quiet so restarts do not repeat secrets.
		case err != nil:
			log.Fatalf("bootstrap: %v", err)
		default:
			log.Printf("root tenant created - first API key (shown once, copy it now): %s", key)
		}
	}

	hs := &http.Server{
		Addr:              *addr,
		Handler:           server.Handler(db),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("listening on %s", *addr)
	log.Fatal(hs.ListenAndServe())
}
