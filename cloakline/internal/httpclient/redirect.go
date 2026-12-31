package httpclient

import (
	"net/http"
	"strings"
)

// SameOrigin reports whether a redirect stays on the scheme and host (and
// port, as written) of the request that started the chain. Following any
// other redirect would carry credentials and the request body, which holds the
// user's prompt, somewhere the caller did not send them: an https to http
// redirect sends them in clear text.
func SameOrigin(req *http.Request, via []*http.Request) bool {
	if len(via) == 0 {
		return true
	}
	first := via[0].URL
	return strings.EqualFold(req.URL.Scheme, first.Scheme) && strings.EqualFold(req.URL.Host, first.Host)
}
