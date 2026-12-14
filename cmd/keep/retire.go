package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"

	"github.com/entire-vc/evc-keep/internal/reqid"
	"github.com/google/uuid"
)

// retireResult is the server's whole answer to a carrier retire: references
// and a closed state. Nothing else is decoded or printed.
type retireResult struct {
	OK        bool   `json:"ok"`
	RequestID string `json:"request_id"`
	CarrierID string `json:"carrier_id"`
	Status    string `json:"status"`
}

var errRetireAnswer = errors.New("unexpected carrier retire answer")

// runCarriersRetire takes one carrier of a secret out of management. A
// human admin's token only; a prod secret waits for another admin (exit 3).
func runCarriersRetire(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	fs := flag.NewFlagSet("carriers retire", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	g := bindGlobalFlags(fs, getenv)
	secretID := fs.String("secret", "", "id of the secret the carrier belongs to")
	carrierID := fs.String("carrier", "", "id of the carrier to retire")
	requestID := fs.String("request-id", "", "idempotency key; repeat the same value to retry")
	if fs.Parse(args) != nil || fs.NArg() != 0 || uuid.Validate(*secretID) != nil || uuid.Validate(*carrierID) != nil ||
		(*requestID != "" && !reqid.Valid(*requestID)) {
		_, _ = fmt.Fprintln(stderr, "keep carriers retire: --secret and --carrier ids are required; see keep --help")
		return 2
	}
	c, err := g.newClient(getenv, stderr)
	if err != nil {
		return reportErr(stderr, err)
	}
	endpoint := c.baseURL + "/orgs/" + url.PathEscape(c.org) + "/secrets/" + url.PathEscape(*secretID) +
		"/carriers/" + url.PathEscape(*carrierID) + "/retire"
	var body any
	if *requestID != "" {
		body = map[string]string{"request_id": *requestID}
	}
	status, raw, err := c.doEndpoint("POST", endpoint, body)
	var ae *apiError
	if errors.As(err, &ae) && ae.ErrorClass == "approval_required" {
		reportErr(stderr, err)
		return 3
	}
	if err != nil {
		return reportErr(stderr, err)
	}
	var res retireResult
	if err = decodeBody(raw, &res); err != nil {
		return reportErr(stderr, err)
	}
	if status != 200 || !res.OK || res.Status != "retired" || res.CarrierID != *carrierID || !reqid.Valid(res.RequestID) {
		return reportErr(stderr, errRetireAnswer)
	}
	if g.jsonOut {
		if err = json.NewEncoder(stdout).Encode(res); err != nil {
			return 1
		}
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "carrier %s retired (request_id=%s)\n", res.CarrierID, res.RequestID)
	return 0
}
