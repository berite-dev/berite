//go:build ignore

package main

import (
	"crypto/tls"
	"net/http"
)

func clients(insecure bool) []*http.Client {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	// ruleid: berite.go.tls-verify-disabled
	cfg.InsecureSkipVerify = true
	return []*http.Client{
		{Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			// ruleid: berite.go.tls-verify-disabled
			InsecureSkipVerify: true,
		}}},
		{Transport: &http.Transport{TLSClientConfig: &tls.Config{
			// ok: berite.go.tls-verify-disabled
			InsecureSkipVerify: false,
		}}},
		// ok: berite.go.tls-verify-disabled
		{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13}}},
	}
}
