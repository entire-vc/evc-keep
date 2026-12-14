// paircheck witnesses synthetic version pairs on an isolated testbed.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
)

const (
	proofFile  = "/etc/keep-exec-pair/digests"
	launchFile = "/var/lib/keep-exec-pair/launches"
)

func main() {
	os.Exit(check())
}

func check() int {
	// This receipt counts every launch, including a bad environment or argv.
	f, err := os.OpenFile(launchFile, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return 1
	}
	_, writeErr := f.WriteString("launched\n")
	if err := f.Close(); err != nil || writeErr != nil {
		return 1
	}
	if len(os.Args) != 1 {
		return 2
	}
	proof, err := os.ReadFile(proofFile)
	if err != nil {
		return 3
	}
	var pair []string
	if json.Unmarshal([]byte(os.Getenv("KEEP_SYNTHETIC_PAIR")), &pair) != nil || len(pair) != 2 || pair[0] == "" || pair[1] == "" || pair[0] == pair[1] {
		return 4
	}
	digests := strings.Fields(string(proof))
	if len(digests) != len(pair) {
		return 3
	}
	for i, value := range pair {
		digest := sha256.Sum256([]byte(value))
		if hex.EncodeToString(digest[:]) != digests[i] {
			return 4
		}
	}
	return 0
}
