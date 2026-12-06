package main

import (
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/MSK998/authz-service/internal/server"
	"github.com/MSK998/authz-service/internal/store"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:9876", "listen address")
	dbPath := flag.String("db", "./store.db", "path to the SQLite database")
	flag.Parse()

	db, err := store.New(*dbPath)
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer db.Close()

	if err := db.Migrate(); err != nil {
		log.Fatalf("migrate: %v", err)
	}

	hs := &http.Server{
		Addr:              *addr,
		Handler:           server.Handler(db),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("listening on %s", *addr)
	log.Fatal(hs.ListenAndServe())
}
