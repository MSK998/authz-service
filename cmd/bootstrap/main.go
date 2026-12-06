// Command bootstrap creates the root tenant and prints its first API key.
//
//	bootstrap            create the root tenant (fails if it already exists)
//	bootstrap -new-key   issue an additional root key (recovery)
//
// The key is written to stdout once and never stored; everything else goes to stderr.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"

	"github.com/MSK998/authz-service/internal/bootstrap"
	"github.com/MSK998/authz-service/internal/store"
)

func main() {
	dbPath := flag.String("db", "./store.db", "path to the SQLite database")
	newKey := flag.Bool("new-key", false, "issue an additional key for the existing root admin")
	flag.Parse()

	db, err := store.New(*dbPath)
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		log.Fatalf("migrate: %v", err)
	}

	ctx := context.Background()
	var key string
	if *newKey {
		key, err = bootstrap.NewRootKey(ctx, db)
	} else {
		key, err = bootstrap.CreateRoot(ctx, db)
	}
	if err != nil {
		db.Close()
		log.Fatal(err)
	}
	log.Printf("root key created; store it now, it cannot be shown again")
	fmt.Println(key)
}
