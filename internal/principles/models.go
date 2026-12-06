package principles

import "time"

type Permission string

// Principle is the API resource: a subject and the permissions granted to it.
// Every endpoint that returns a principle returns this shape, and Permissions
// is always present (an empty array, never null).
type Principle struct {
	Subject     string       `json:"subject"`
	Permissions []Permission `json:"permissions"`
	CreatedAt   time.Time    `json:"created_at"`
}

type CreatePrincipleRequest struct {
	Subject     string   `json:"subject"`
	Permissions []string `json:"permissions"`
}

type UpdatePrincipleRequest struct {
	Permissions []string `json:"permissions"`
}
