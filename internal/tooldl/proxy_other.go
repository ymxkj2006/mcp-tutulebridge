//go:build !windows

package tooldl

import "net/http"

// httpClient uses the standard env proxy handling off Windows.
func httpClient() *http.Client { return http.DefaultClient }
