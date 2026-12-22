package main

import (
	"encoding/json"
	"io"
	"net/http"
	"time"
)

func readJSON(r *http.Request, v any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v)
}

func nowUTC() time.Time { return time.Now().UTC() }
