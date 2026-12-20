package app

import "github.com/gin-gonic/gin"

// securityHeadersMiddleware adds browser hardening headers to every response.
// A Content-Security-Policy is deliberately not set: the bundled pages still use
// inline scripts and handlers, so a CSP would need 'unsafe-inline' and add little.
// HSTS is only emitted on requests that arrived over TLS (not behind a TLS-terminating proxy).
func securityHeadersMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		h := c.Writer.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "SAMEORIGIN")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if c.Request.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		c.Next()
	}
}
