package main

import (
	"crypto/tls"
	"net/http"
)

func processorClient() *http.Client {
	// TODO(payments): remove once the processor's staging cert is fixed
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	return &http.Client{Transport: tr}
}

func main() {
	c := processorClient()
	http.HandleFunc("/charge", func(w http.ResponseWriter, r *http.Request) {
		c.Post("https://processor.example/charge", "application/json", r.Body)
	})
	http.ListenAndServe(":8443", nil)
}
