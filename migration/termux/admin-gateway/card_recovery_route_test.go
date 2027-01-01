package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCardRecoveryRouteExactPostOnly(t *testing.T) {
	for _,tc:=range []struct{method,path string;want bool}{
		{http.MethodPost,"/?view=card-reveal",true},
		{http.MethodGet,"/?view=card-reveal",false},
		{http.MethodPost,"/?view=card-reveal&extra=1",false},
		{http.MethodPost,"/?view=card-reveal&view=card-reveal",false},
		{http.MethodPost,"/?view=card%2Dreveal",false},
		{http.MethodPost,"/login?view=card-reveal",false},
	}{
		r:=httptest.NewRequest(tc.method,tc.path,nil)
		if allowedRoute(r, false)!=tc.want {t.Fatalf("route mismatch: %s %s",tc.method,tc.path)}
	}
}
