// Package httpx holds small HTTP response helpers shared by the handlers.
package httpx

import (
	"encoding/json"
	"net/http"
)

func JSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func Error(w http.ResponseWriter, code int, msg string) {
	JSON(w, code, map[string]string{"message": msg})
}

// Internal writes a generic 500 without leaking details.
func Internal(w http.ResponseWriter) { Error(w, http.StatusInternalServerError, "internal error") }
