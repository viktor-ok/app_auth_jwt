package auth

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// Paso 1: Definir las reclamaciones JWT
// Las declaraciones JWT son afirmaciones sobre una entidad
// (normalmente información del usuario) y metadatos adicionales.
// Las declaraciones comunes incluyen:
//
// sub (sujeto):               Identifica al usuario.
// exp (tiempo de expiración): Establece la fecha de expiración del token.
// iat (emitido en):           Registra la hora de creación del token.

// Paso 2: Crear una clave de firma
// Para garantizar la integridad y autenticidad del token,
// necesitará una clave de firma. Dos opciones comunes son:
//
// HMAC (clave secreta compartida):      Eficiente y sencillo para la mayoría de las aplicaciones.
// RSA  (par de claves pública/privada): Ideal cuando se requiere firma asimétrica.

// Paso 3: Firma el token
// Finalmente, utilice la clave de firma que haya elegido para generar el JWT firmado.

// -------------------------------------------------------------------------------------------------

// extractTokenFromHeader extrae el token JWT de la cabecera Authorization.
func extractTokenFromHeader(r *http.Request) (string, error) {
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		return "", fmt.Errorf("missing Authorization header")
	}

	token := strings.Split(authHeader, " ")
	if len(token) != 2 || token[0] != "Bearer" {
		return "", fmt.Errorf("invalid Authorization header format")
	}

	return token[1], nil
}

// validateToken valida el token JWT y devuelve el token parseado si es válido.
// usando la misma clave de firma que se usó para firmar el token.
func validateToken(tokenStr string, signingKey []byte) (*jwt.Token, error) {

	tk, err := jwt.Parse(tokenStr, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return signingKey, nil
	})

	if err != nil {
		return nil, fmt.Errorf("invalid token: %v", err)
	}

	if claims, ok := tk.Claims.(jwt.MapClaims); ok && tk.Valid {
		fmt.Println("Token is valid!")
		fmt.Printf("User ID: %s\n", claims["user_id"])
		return tk, nil
	}

	return nil, fmt.Errorf("invalid token claims")
	// La func Parse comprueba automáticamente exp claim
	// si existe y devuelve un error si el token ha caducado.
}

// handler Gestionar la caducidad de los tokens y los tokens no válidos.
func handler(w http.ResponseWriter, r *http.Request) {

	// Extract token from the request
	tokenString, err := extractTokenFromHeader(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}

	// Validate and parse the token
	_, err = validateToken(tokenString, SecretKey())
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}

	// If valid, proceed with the request
	fmt.Fprintf(w, "Welcome! Token is valid.")
}

// JWTMiddleware is a middleware that validates JWT tokens in the Authorization header.
func JWTMiddleware(next http.Handler, signingKey []byte) http.Handler {

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// extract token from Authorization header
		tokenStr, err := extractTokenFromHeader(r)
		if err != nil {
			http.Error(w, "Unauthorized: "+err.Error(), http.StatusUnauthorized)
			return
		}

		// validate token
		_, err = validateToken(tokenStr, signingKey)
		if err != nil {
			http.Error(w, "Unauthorized: "+err.Error(), http.StatusUnauthorized)
			return
		}

		// Call the next handler if token is valid
		next.ServeHTTP(w, r)
	})
}

// -------------------------------------------------------------------------------------------------

// Buenas prácticas de seguridad con JWT de Golang
// JWT admite múltiples algoritmos de firma, pero su seguridad varía:

// * HS256 (HMAC + SHA-256):
// Algoritmo de clave simétrica en el que ambas partes comparten la misma clave secreta.

// * RS256 (RSA + SHA-256):
// Algoritmo de clave asimétrica que utiliza una clave privada para la firma
// y una clave pública para la verificación.

// Recomendación:
// Utilice RS256 para mejorar la seguridad,
// especialmente en sistemas distribuidos
// donde solo el servidor firmante necesita acceso a la clave privada.
//
// token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)

// --------------------------------

// Mantén tus llaves secretas a salvo.
// La seguridad de los JWT depende en gran medida de la confidencialidad de las claves de firma.
// Si la clave secreta (para HS256) o la clave privada (para RS256) se ven comprometidas,
// los atacantes pueden falsificar tokens.

// Recomendaciones:
// Almacene las claves de forma segura utilizando variables de entorno
// o herramientas de gestión de secretos (por ejemplo, AWS Secrets Manager, HashiCorp Vault).
// Nunca incluyas claves directamente en el código fuente.
//
// * export JWT_SECRET_KEY="your_secret_key"
// * signingKey := []byte(os.Getenv("JWT_SECRET_KEY"))

// --------------------------------

// Limitar la vida útil de JWT
// Los tokens deberían tener una vida útil corta para minimizar
// el riesgo de uso indebido en caso de filtración.

// Recomendación:
// Establezca palzos razonable en 'exp expiración' para la caducidad,
// como por ejemplo 15 minutos.
// Combine esto con un mecanismo de token de actualización para sesiones prolongadas.
//
// claims := jwt.RegisteredClaims{
//     ExpiresAt: jwt.NewNumericDate(time.Now().Add(15 * time.Minute)),
// }

// --------------------------------

// Utilice almacenamiento seguro para JWT.
// El lugar donde se almacenan los JWT en el lado del cliente influye en su seguridad:

// * LocalStorage/SessionStorage:
//   Vulnerable a ataques XSS.
//
// * HTTP-only Cookies:
//   Son más seguras, ya que no son accesibles a través de JavaScript.
//
// * Recomendación:
//   Almacene los JWT en cookies seguras y de solo HTTP para prevenir ataques XSS y garantizar una transmisión segura.

// --------------------------------

// Gestionar y actualizar tokens caducados
// Los tokens caducados deben gestionarse adecuadamente para evitar la frustración del usuario.

// Implementación:
// * Detectar la expiración del token mediante la claims exp.
// * Utilice un token de actualización (con una vigencia más larga)
//   para emitir nuevos tokens de acceso sin que el usuario tenga que iniciar sesión de nuevo.
//
// if claims, ok := token.Claims.(jwt.MapClaims); ok && !token.Valid {
//     if err == jwt.ErrTokenExpired {
//         // Handle token refresh
//     }
// }

// --------------------------------

// Gestión segura de claves
// Implementar estrategias de gestión clave para prevenir el acceso no autorizado:

// * Cambie periódicamente las claves de firma para limitar la exposición en caso de una brecha de seguridad.
//
// * Carga las claves desde variables de entorno en lugar de incrustarlas en tu código.
//
// * Para RS256, distribuya de forma segura la clave pública a los servicios de verificación,
//   manteniendo la clave privada confidencial.
//
// Ejemplo para cargar claves de forma segura:
//
// privateKey, err := jwt.ParseRSAPrivateKeyFromPEM([]byte(os.Getenv("PRIVATE_KEY")))
// publicKey, err := jwt.ParseRSAPublicKeyFromPEM([]byte(os.Getenv("PUBLIC_KEY")))

// -------------------------------------------------------------------------------------------------
