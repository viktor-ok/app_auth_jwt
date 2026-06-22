package auth

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// CustomClaims defines the structure of the JWT payload
type CustomClaims struct {
	UserID string `json:"user_id"`
	jwt.RegisteredClaims
}

type User struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Password string `json:"password"`
}

func LoginAuthenticationController(w http.ResponseWriter, r *http.Request) {

	// get user from request body
	var user User
	err := json.NewDecoder(r.Body).Decode(&user)
	if err != nil {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}

	// Check credentials
	if user.Username != "victor" && user.Password != "secret" {
		http.Error(w, "Invalid credentials", http.StatusUnauthorized)
		return
	}

	// Define the claims
	claims := CustomClaims{
		UserID: user.ID, // Custom claim
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "go-jwt-auth",                                     // Who issued the token
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)), // Token expiry
			IssuedAt:  jwt.NewNumericDate(time.Now()),                    // Token issued time
			Subject:   "auth_token",                                      // Subject claim
		},
	}

	// Create a new token with the claims
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)

	// Sign the token using the signing key
	tokenString, err := token.SignedString(SecretKey())
	if err != nil {
		fmt.Println("Error signing token:", err)
		return
	}

	// Set the Authorization header
	// authBearer := fmt.Sprintf("Bearer %s", tokenString)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	r.Header.Set("Authorization", tokenString)
	err = json.NewEncoder(w).Encode(map[string]string{"token": tokenString})
	if err != nil {
		http.Error(w, "Error encoding response", http.StatusInternalServerError)
		return
	}

	// curl -v -X POST http://localhost:3021/login -H "Content-Type: application/json" -d '{"username": "victor", "password": "secret"}'
}
