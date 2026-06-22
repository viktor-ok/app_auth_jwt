// Package auth ...
package auth

import (
	"fmt"
	"log"
	"net/http"
)

func RoutesWithServeMux() {
	// server standar library
	mux := http.NewServeMux()

	// public endpoint
	mux.HandleFunc("/public", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "Welcome! this is a public endpoint.")
	})

	// protected endpoint
	protectedHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "Hello! this is a protected endpoint")
	})

	mux.HandleFunc("/login", LoginAuthenticationController)
	mux.Handle("/protected", JWTMiddleware(protectedHandler, SecretKey()))

	fmt.Println("Server running on http://localhost:3021")
	log.Fatal(http.ListenAndServe(":3021", mux))
}
