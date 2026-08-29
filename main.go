package main

import (
	"log"

	_ "modernc.org/sqlite"
)

func main() {
	var err error
	if db, err = openDB("otp.db"); err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	log.Fatal(routes().Run(":8080"))
}
