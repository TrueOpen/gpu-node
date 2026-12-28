package txclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The price is cached, and read again at once after a refusal. If that fails it is not known.
func TestExpiredGasPriceIsReadAgainAtOnce(t *testing.T) {
	price := "0uto1"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if price == "" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"minimum_gas_price":"` + price + `"}`))
	}))
	defer server.Close()
	c := NewCosmosHTTPClient(CosmosHTTPConfig{Endpoint: server.URL})
	want := func(want string) {
		t.Helper()
		got, known := c.ChainGasPrice(context.Background(), "uto1")
		if known != (want != "") || known && got.RatString() != want {
			t.Fatalf("price %v (known %v), want %q", got, known, want)
		}
	}
	want("0")
	price = "5.25uto1"
	want("0")
	c.ExpireGasPrice()
	want("21/4")
	price = ""
	c.ExpireGasPrice()
	want("")
}
